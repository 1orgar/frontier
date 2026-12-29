use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::crypto::{
    JwtClaims, base64url_encode, ct_eq, os_random_bytes, pbkdf2_hmac_sha256, sign_jwt_hs256,
    verify_jwt_hs256,
};
use crate::oidc::{OidcClient, OidcPublicMeta};

const PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_LOGIN_FAILURES: u8 = 6;
const LOCKOUT_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_LOGIN_IPS: usize = 4_096;

/// Four-tier Role-Based Access Control (RBAC) hierarchy for `frontier-web`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RbacRole {
    /// Authenticated SSO account with no assigned Frontier role -> shown "Access Restricted" screen (`403` on data/control APIs).
    None = 0,
    /// Read-only observability, X-Ray, Shield inspection, and ClickHouse Analytics querying/export.
    Viewer = 1,
    /// Day-to-day NetOps operator: IP/CIDR bans, StrategyPlaybook pins/sync, NeuralEngine training, and traffic/desync tuning.
    Editor = 2,
    /// Full administrative control including alert webhooks/tokens, whitelists, mass ban purge, and global engine reset.
    Admin = 3,
}

impl RbacRole {
    pub fn from_claim_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" | "frontier-admin" | "frontier_admin" | "superadmin" => Self::Admin,
            "editor" | "frontier-editor" | "frontier_editor" | "operator" | "frontier-operator" => {
                Self::Editor
            }
            "viewer" | "frontier-viewer" | "frontier_viewer" | "readonly" | "read-only"
            | "auditor" => Self::Viewer,
            _ => Self::None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }

    #[inline]
    pub const fn satisfies(self, min_required: Self) -> bool {
        (self as u8) >= (min_required as u8)
    }
}

/// Maps a list of raw IdP/ZITADEL role/group claims to the highest matching canonical Frontier RBAC role.
/// Returns `RbacRole::None` (`"none"`) when no recognized Frontier role is present (never defaults to `Admin`).
pub fn map_oidc_roles_to_rbac(roles: &[String]) -> RbacRole {
    let mut best = RbacRole::None;
    for r in roles {
        let cand = RbacRole::from_claim_str(r);
        if cand > best {
            best = cand;
        }
    }
    best
}

#[derive(Clone, Copy)]
struct IpAttemptState {
    failures: u8,
    window_start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoginSuccess {
    pub token: String,
    pub user: String,
    pub role: String,
    pub auth: String,
    pub expires_at: u64,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthProvidersResponse {
    pub local_enabled: bool,
    pub oidc: OidcPublicMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    LocalAuthDisabled,
    InvalidCredentials,
    RateLimited { retry_after_secs: u64 },
    InvalidOrExpiredToken(String),
    RevokedToken,
}

pub struct AuthManager {
    username: String,
    password_salt: [u8; 16],
    password_dk: [u8; 32],
    jwt_secret: Vec<u8>,
    jwt_ttl_secs: u64,
    local_auth_enabled: bool,
    oidc: Option<Arc<OidcClient>>,
    ip_attempts: Mutex<HashMap<IpAddr, IpAttemptState>>,
    revoked_jtis: Mutex<HashMap<String, u64>>,
}

impl AuthManager {
    pub fn new(
        username: String,
        password: &str,
        jwt_secret: Option<String>,
        jwt_ttl_secs: u64,
    ) -> Self {
        let password_salt = os_random_bytes::<16>();
        let password_dk =
            pbkdf2_hmac_sha256(password.as_bytes(), &password_salt, PBKDF2_ITERATIONS);
        let secret_bytes = match jwt_secret {
            Some(s) if s.len() >= 16 => s.into_bytes(),
            _ => os_random_bytes::<32>().to_vec(),
        };

        Self {
            username,
            password_salt,
            password_dk,
            jwt_secret: secret_bytes,
            jwt_ttl_secs: jwt_ttl_secs.max(60),
            local_auth_enabled: true,
            oidc: None,
            ip_attempts: Mutex::new(HashMap::new()),
            revoked_jtis: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_oidc(mut self, oidc: Option<Arc<OidcClient>>, local_auth_enabled: bool) -> Self {
        // Prevent accidental lockout: only disable local auth when OIDC is actually configured
        self.local_auth_enabled = local_auth_enabled || oidc.is_none();
        self.oidc = oidc;
        self
    }

    pub fn oidc(&self) -> Option<&Arc<OidcClient>> {
        self.oidc.as_ref()
    }

    pub fn local_auth_enabled(&self) -> bool {
        self.local_auth_enabled
    }

    pub fn providers_meta(&self) -> AuthProvidersResponse {
        let oidc = match &self.oidc {
            Some(client) => client.public_meta(),
            None => OidcPublicMeta {
                enabled: false,
                provider_name: "OIDC".to_string(),
                login_url: "/api/auth/oidc/login".to_string(),
            },
        };
        AuthProvidersResponse {
            local_enabled: self.local_auth_enabled,
            oidc,
        }
    }

    pub fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn login(
        &self,
        peer_ip: IpAddr,
        user: &str,
        password: &str,
        now_secs: u64,
    ) -> Result<LoginSuccess, AuthError> {
        if !self.local_auth_enabled {
            return Err(AuthError::LocalAuthDisabled);
        }

        // 1. Check sliding-window brute-force lockout per IP
        {
            let mut map = self.ip_attempts.lock().unwrap();
            if let Some(st) = map.get_mut(&peer_ip) {
                let elapsed = now_secs.saturating_sub(st.window_start);
                if elapsed >= LOCKOUT_WINDOW_SECS {
                    map.remove(&peer_ip);
                } else if st.failures >= MAX_LOGIN_FAILURES {
                    return Err(AuthError::RateLimited {
                        retry_after_secs: LOCKOUT_WINDOW_SECS - elapsed,
                    });
                }
            }
        }

        // 2. Constant-time username + PBKDF2-HMAC-SHA256 password check
        let candidate_dk =
            pbkdf2_hmac_sha256(password.as_bytes(), &self.password_salt, PBKDF2_ITERATIONS);
        let user_ok = ct_eq(user.as_bytes(), self.username.as_bytes());
        let pass_ok = ct_eq(&candidate_dk, &self.password_dk);

        if !(user_ok && pass_ok) {
            self.record_login_failure(peer_ip, now_secs);
            return Err(AuthError::InvalidCredentials);
        }

        // Clear failure counter on valid login
        self.ip_attempts.lock().unwrap().remove(&peer_ip);

        Ok(self.issue_token(&self.username, now_secs))
    }

    pub fn record_login_failure(&self, peer_ip: IpAddr, now_secs: u64) {
        let mut map = self.ip_attempts.lock().unwrap();
        if map.len() >= MAX_TRACKED_LOGIN_IPS && !map.contains_key(&peer_ip) {
            map.retain(|_, st| now_secs.saturating_sub(st.window_start) < LOCKOUT_WINDOW_SECS);
            if map.len() >= MAX_TRACKED_LOGIN_IPS
                && let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, st)| st.window_start)
                    .map(|(&ip, _)| ip)
            {
                map.remove(&oldest_ip);
            }
        }
        let entry = map.entry(peer_ip).or_insert(IpAttemptState {
            failures: 0,
            window_start: now_secs,
        });
        entry.failures = entry.failures.saturating_add(1);
    }

    pub fn tracked_login_ips_len(&self) -> usize {
        self.ip_attempts.lock().unwrap().len()
    }

    pub fn issue_token(&self, subject: &str, now_secs: u64) -> LoginSuccess {
        self.issue_token_with_role_and_method(subject, "admin", "local", now_secs)
    }

    pub fn issue_token_with_role_and_method(
        &self,
        subject: &str,
        role: &str,
        auth_method: &str,
        now_secs: u64,
    ) -> LoginSuccess {
        let canonical_role = RbacRole::from_claim_str(role).as_str();
        let jti = base64url_encode(&os_random_bytes::<12>());
        let exp = now_secs + self.jwt_ttl_secs;
        let claims = JwtClaims {
            iss: "frontier-web".to_string(),
            sub: subject.to_string(),
            role: canonical_role.to_string(),
            auth: auth_method.to_string(),
            iat: now_secs,
            exp,
            jti,
        };
        let token = sign_jwt_hs256(&claims, &self.jwt_secret);
        LoginSuccess {
            token,
            user: subject.to_string(),
            role: canonical_role.to_string(),
            auth: auth_method.to_string(),
            expires_at: exp,
            ttl_secs: self.jwt_ttl_secs,
        }
    }

    pub fn verify_token(&self, token: &str, now_secs: u64) -> Result<JwtClaims, AuthError> {
        let claims = verify_jwt_hs256(token, &self.jwt_secret, now_secs)
            .map_err(AuthError::InvalidOrExpiredToken)?;

        let mut rev = self.revoked_jtis.lock().unwrap();
        rev.retain(|_, &mut exp| exp > now_secs);
        if rev.contains_key(&claims.jti) {
            return Err(AuthError::RevokedToken);
        }
        Ok(claims)
    }

    pub fn revoke_token(&self, token: &str, now_secs: u64) {
        if let Ok(claims) = verify_jwt_hs256(token, &self.jwt_secret, now_secs) {
            let mut rev = self.revoked_jtis.lock().unwrap();
            rev.retain(|_, &mut exp| exp > now_secs);
            rev.insert(claims.jti, claims.exp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_login_jwt_refresh_revocation_and_bruteforce_lockout() {
        let mgr = AuthManager::new(
            "admin".into(),
            "StrongPass!2026",
            Some("super-secret-jwt-signing-key-012345".into()),
            3600,
        );
        let ip: IpAddr = "10.0.0.5".parse().unwrap();

        // Valid login -> verified JWT -> revoke on logout -> rejected afterwards
        let ok = mgr.login(ip, "admin", "StrongPass!2026", 1_000).unwrap();
        let claims = mgr.verify_token(&ok.token, 1_010).unwrap();
        assert_eq!(claims.sub, "admin");

        mgr.revoke_token(&ok.token, 1_020);
        assert_eq!(
            mgr.verify_token(&ok.token, 1_021),
            Err(AuthError::RevokedToken)
        );

        // 6 wrong password attempts trigger rate-limit lockout, lifted after 60s
        for _ in 0..MAX_LOGIN_FAILURES {
            assert_eq!(
                mgr.login(ip, "admin", "wrong", 2_000),
                Err(AuthError::InvalidCredentials)
            );
        }
        assert!(matches!(
            mgr.login(ip, "admin", "StrongPass!2026", 2_010),
            Err(AuthError::RateLimited { .. })
        ));
        assert!(mgr.login(ip, "admin", "StrongPass!2026", 2_070).is_ok());
    }
}
