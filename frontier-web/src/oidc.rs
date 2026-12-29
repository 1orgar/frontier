use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::map_oidc_roles_to_rbac;
use crate::crypto::{
    base64_std_encode, base64url_decode, base64url_encode, ct_eq, os_random_bytes, sha256,
};

const DISCOVERY_CACHE_TTL_SECS: u64 = 3_600;
const PENDING_STATE_TTL_SECS: u64 = 600;
const MAX_PENDING_STATES: usize = 256;
const ID_TOKEN_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcTokenAuthMethod {
    Auto,
    Basic,
    Post,
    None,
}

impl OidcTokenAuthMethod {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic" | "client_secret_basic" => Self::Basic,
            "post" | "client_secret_post" => Self::Post,
            "none" | "pkce" => Self::None,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub scopes: String,
    pub provider_name: String,
    pub token_auth_method: OidcTokenAuthMethod,
    pub allowed_roles: Vec<String>,
    pub allowed_users: Vec<String>,
    pub insecure_skip_verify: bool,
}

impl OidcConfig {
    pub fn normalized_issuer(&self) -> &str {
        self.issuer_url.trim().trim_end_matches('/')
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingOidcAuth {
    code_verifier: String,
    nonce: String,
    browser_bind: String,
    redirect_uri: String,
    created_at: u64,
}

#[derive(Debug, Clone)]
pub struct OidcStartRedirect {
    pub authorize_url: String,
    pub context_cookie_value: String,
    pub is_https: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcVerifiedIdentity {
    pub username: String,
    pub sub: String,
    pub email: Option<String>,
    pub role: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    ProviderError(String),
    InvalidState(String),
    DiscoveryFailed(String),
    TokenExchangeFailed(String),
    InvalidIdToken(String),
    UserInfoFailed(String),
    AccessDenied(String),
}

impl OidcError {
    pub fn user_message(&self) -> String {
        match self {
            Self::ProviderError(m)
            | Self::InvalidState(m)
            | Self::DiscoveryFailed(m)
            | Self::TokenExchangeFailed(m)
            | Self::InvalidIdToken(m)
            | Self::UserInfoFailed(m)
            | Self::AccessDenied(m) => m.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OidcPublicMeta {
    pub enabled: bool,
    pub provider_name: String,
    pub login_url: String,
}

#[derive(Deserialize)]
struct OidcTokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct OAuthErrorPayload {
    error: Option<String>,
    error_description: Option<String>,
}

pub struct OidcClient {
    cfg: OidcConfig,
    discovery_cache: Mutex<Option<(OidcDiscoveryDoc, u64)>>,
    pending: Mutex<HashMap<String, PendingOidcAuth>>,
}

impl OidcClient {
    pub fn new(mut cfg: OidcConfig) -> Result<Self, String> {
        cfg.issuer_url = cfg.issuer_url.trim().trim_end_matches('/').to_string();
        cfg.client_id = cfg.client_id.trim().to_string();
        cfg.client_secret = cfg
            .client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.redirect_uri = cfg
            .redirect_uri
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.post_logout_redirect_uri = cfg
            .post_logout_redirect_uri
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if cfg.scopes.trim().is_empty() {
            cfg.scopes = "openid profile email urn:zitadel:iam:org:project:roles".to_string();
        }
        if cfg.provider_name.trim().is_empty() {
            cfg.provider_name = "OIDC".to_string();
        }

        if cfg.issuer_url.is_empty() {
            return Err("OIDC issuer URL cannot be empty".into());
        }
        if !cfg.issuer_url.starts_with("https://") && !cfg.issuer_url.starts_with("http://") {
            return Err("OIDC issuer URL must start with https:// or http://".into());
        }
        if cfg.client_id.is_empty() {
            return Err("OIDC client_id cannot be empty".into());
        }

        Ok(Self {
            cfg,
            discovery_cache: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub fn public_meta(&self) -> OidcPublicMeta {
        OidcPublicMeta {
            enabled: true,
            provider_name: self.cfg.provider_name.clone(),
            login_url: "/api/auth/oidc/login".to_string(),
        }
    }

    pub fn provider_name(&self) -> &str {
        &self.cfg.provider_name
    }

    pub fn build_logout_url(&self, now_secs: u64) -> Option<String> {
        let post_uri = self.cfg.post_logout_redirect_uri.as_deref()?;
        let doc = self.discover(now_secs).ok()?;
        let end_ep = doc.end_session_endpoint?;
        let sep = if end_ep.contains('?') { '&' } else { '?' };
        Some(format!(
            "{end_ep}{sep}client_id={}&post_logout_redirect_uri={}",
            form_urlencode(&self.cfg.client_id),
            form_urlencode(post_uri)
        ))
    }

    pub fn discover(&self, now_secs: u64) -> Result<OidcDiscoveryDoc, OidcError> {
        {
            let guard = self.discovery_cache.lock().unwrap();
            if let Some((ref doc, fetched_at)) = *guard
                && now_secs.saturating_sub(fetched_at) < DISCOVERY_CACHE_TTL_SECS
            {
                return Ok(doc.clone());
            }
        }

        let well_known = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.normalized_issuer()
        );
        let (status, body) = http_exchange(
            "GET",
            &well_known,
            &[("Accept", "application/json")],
            None,
            self.cfg.insecure_skip_verify,
        )
        .map_err(|e| OidcError::DiscoveryFailed(format!("OIDC discovery недоступен: {e}")))?;

        if !(200..300).contains(&status) {
            return Err(OidcError::DiscoveryFailed(format!(
                "OIDC discovery вернул HTTP {status}"
            )));
        }

        let doc: OidcDiscoveryDoc = serde_json::from_slice(&body).map_err(|e| {
            OidcError::DiscoveryFailed(format!("Некорректный JSON OIDC discovery: {e}"))
        })?;

        if doc.issuer.trim().trim_end_matches('/') != self.cfg.normalized_issuer() {
            return Err(OidcError::DiscoveryFailed(format!(
                "Несовпадение OIDC issuer: ожидался '{}', получен '{}'",
                self.cfg.normalized_issuer(),
                doc.issuer
            )));
        }

        // Enforce HTTPS on discovered endpoints whenever the configured issuer uses `https://`
        // (crucial because ID token verification relies on OIDC Core §3.1.3.7 TLS transport authentication).
        if self.cfg.normalized_issuer().starts_with("https://") {
            for (name, ep) in [
                ("authorization_endpoint", doc.authorization_endpoint.trim()),
                ("token_endpoint", doc.token_endpoint.trim()),
            ] {
                if !ep.starts_with("https://") {
                    return Err(OidcError::DiscoveryFailed(format!(
                        "OIDC discovery `{name}` обязан использовать https:// (получено '{ep}')"
                    )));
                }
            }
            if let Some(ref ui) = doc.userinfo_endpoint
                && !ui.trim().is_empty()
                && !ui.trim().starts_with("https://")
            {
                return Err(OidcError::DiscoveryFailed(format!(
                    "OIDC discovery `userinfo_endpoint` обязан использовать https:// (получено '{ui}')"
                )));
            }
        }

        *self.discovery_cache.lock().unwrap() = Some((doc.clone(), now_secs));
        Ok(doc)
    }

    pub fn resolve_redirect_uri(
        &self,
        req_headers: &HashMap<String, String>,
    ) -> Result<(String, bool), OidcError> {
        self.resolve_redirect_uri_for_peer(req_headers, true)
    }

    pub fn resolve_redirect_uri_for_peer(
        &self,
        req_headers: &HashMap<String, String>,
        peer_is_trusted_proxy: bool,
    ) -> Result<(String, bool), OidcError> {
        if let Some(ref explicit) = self.cfg.redirect_uri {
            let is_https = explicit.starts_with("https://");
            return Ok((explicit.clone(), is_https));
        }

        if !peer_is_trusted_proxy {
            return Err(OidcError::InvalidState(
                "Прямой вход без доверенного reverse-proxy требует явного FRONTIER_WEB_OIDC_REDIRECT_URI"
                    .into(),
            ));
        }

        let proto_raw = req_headers
            .get("x-forwarded-proto")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .unwrap_or("http");
        let proto = if proto_raw.eq_ignore_ascii_case("https") {
            "https"
        } else {
            "http"
        };

        let host_raw = req_headers
            .get("x-forwarded-host")
            .or_else(|| req_headers.get("host"))
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .unwrap_or("");

        if host_raw.is_empty()
            || host_raw.len() > 253
            || !host_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(OidcError::InvalidState(
                "Некорректный заголовок Host; задайте FRONTIER_WEB_OIDC_REDIRECT_URI".into(),
            ));
        }

        Ok((
            format!("{proto}://{host_raw}/api/auth/oidc/callback"),
            proto == "https",
        ))
    }

    pub fn start_authorization(
        &self,
        req_headers: &HashMap<String, String>,
        now_secs: u64,
    ) -> Result<OidcStartRedirect, OidcError> {
        self.start_authorization_for_peer(req_headers, true, now_secs)
    }

    pub fn start_authorization_for_peer(
        &self,
        req_headers: &HashMap<String, String>,
        peer_is_trusted_proxy: bool,
        now_secs: u64,
    ) -> Result<OidcStartRedirect, OidcError> {
        let doc = self.discover(now_secs)?;
        let (redirect_uri, is_https) =
            self.resolve_redirect_uri_for_peer(req_headers, peer_is_trusted_proxy)?;

        let state = base64url_encode(&os_random_bytes::<24>());
        let nonce = base64url_encode(&os_random_bytes::<24>());
        let code_verifier = base64url_encode(&os_random_bytes::<32>());
        let code_challenge = base64url_encode(&sha256(code_verifier.as_bytes()));
        let browser_bind = base64url_encode(&os_random_bytes::<18>());

        {
            let mut map = self.pending.lock().unwrap();
            map.retain(|_, p| now_secs.saturating_sub(p.created_at) < PENDING_STATE_TTL_SECS);
            if map.len() >= MAX_PENDING_STATES
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
            map.insert(
                state.clone(),
                PendingOidcAuth {
                    code_verifier,
                    nonce: nonce.clone(),
                    browser_bind: browser_bind.clone(),
                    redirect_uri: redirect_uri.clone(),
                    created_at: now_secs,
                },
            );
        }

        let sep = if doc.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let authorize_url = format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            doc.authorization_endpoint,
            form_urlencode(&self.cfg.client_id),
            form_urlencode(&redirect_uri),
            form_urlencode(self.cfg.scopes.trim()),
            form_urlencode(&state),
            form_urlencode(&nonce),
            form_urlencode(&code_challenge),
        );

        Ok(OidcStartRedirect {
            authorize_url,
            context_cookie_value: browser_bind,
            is_https,
        })
    }

    pub fn complete_callback(
        &self,
        query: &str,
        context_cookie: Option<&str>,
        now_secs: u64,
    ) -> Result<OidcVerifiedIdentity, OidcError> {
        let params = parse_query_params(query);

        if let Some(err_code) = params.get("error") {
            let desc = params
                .get("error_description")
                .cloned()
                .unwrap_or_else(|| err_code.clone());
            return Err(OidcError::ProviderError(format!(
                "Отказ OIDC провайдера: {desc}"
            )));
        }

        let state = params
            .get("state")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::InvalidState("Отсутствует параметр OIDC state".into()))?;
        let code = params
            .get("code")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::InvalidState("Отсутствует код авторизации OIDC".into()))?;

        let pending = {
            let mut map = self.pending.lock().unwrap();
            map.retain(|_, p| now_secs.saturating_sub(p.created_at) < PENDING_STATE_TTL_SECS);
            map.remove(state)
        }
        .ok_or_else(|| {
            OidcError::InvalidState("Сессия входа OIDC истекла или уже использована".into())
        })?;

        let cookie_val = context_cookie.ok_or_else(|| {
            OidcError::InvalidState("Отсутствует защитная cookie контекста OIDC (CSRF)".into())
        })?;
        if !ct_eq(cookie_val.as_bytes(), pending.browser_bind.as_bytes()) {
            return Err(OidcError::InvalidState(
                "Несовпадение защитной cookie контекста OIDC (CSRF)".into(),
            ));
        }

        let doc = self.discover(now_secs)?;
        let token_res = self.exchange_code(&doc, code, &pending)?;

        let raw_id_token = token_res.id_token.as_deref().ok_or_else(|| {
            OidcError::InvalidIdToken(
                "Провайдер OIDC не вернул id_token (проверьте scope openid)".into(),
            )
        })?;

        let id_claims = self.validate_id_token_claims(raw_id_token, &pending.nonce, now_secs)?;
        let sub = id_claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::InvalidIdToken("В id_token отсутствует claim sub".into()))?
            .to_string();

        let userinfo_claims = match (
            doc.userinfo_endpoint.as_deref(),
            token_res.access_token.as_deref(),
        ) {
            (Some(ui_ep), Some(at)) if !ui_ep.is_empty() && !at.is_empty() => {
                Some(self.fetch_userinfo(ui_ep, at, &sub)?)
            }
            _ => None,
        };

        self.authorize_and_build_identity(&sub, &id_claims, userinfo_claims.as_ref())
    }

    fn effective_auth_method(&self, doc: &OidcDiscoveryDoc) -> OidcTokenAuthMethod {
        let Some(ref sec) = self.cfg.client_secret else {
            return OidcTokenAuthMethod::None;
        };
        if sec.is_empty() {
            return OidcTokenAuthMethod::None;
        }
        match self.cfg.token_auth_method {
            OidcTokenAuthMethod::Basic => OidcTokenAuthMethod::Basic,
            OidcTokenAuthMethod::Post => OidcTokenAuthMethod::Post,
            OidcTokenAuthMethod::None => OidcTokenAuthMethod::None,
            OidcTokenAuthMethod::Auto => {
                if !doc.token_endpoint_auth_methods_supported.is_empty()
                    && !doc
                        .token_endpoint_auth_methods_supported
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case("client_secret_basic"))
                    && doc
                        .token_endpoint_auth_methods_supported
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case("client_secret_post"))
                {
                    OidcTokenAuthMethod::Post
                } else {
                    OidcTokenAuthMethod::Basic
                }
            }
        }
    }

    fn exchange_code(
        &self,
        doc: &OidcDiscoveryDoc,
        code: &str,
        pending: &PendingOidcAuth,
    ) -> Result<OidcTokenResponse, OidcError> {
        let method = self.effective_auth_method(doc);
        let mut form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            form_urlencode(code),
            form_urlencode(&pending.redirect_uri),
            form_urlencode(&pending.code_verifier),
        );

        let mut basic_hdr = String::new();
        match (method, self.cfg.client_secret.as_deref()) {
            (OidcTokenAuthMethod::Basic, Some(sec)) => {
                basic_hdr = build_client_secret_basic_header(&self.cfg.client_id, sec);
            }
            (OidcTokenAuthMethod::Post, Some(sec)) => {
                form.push_str(&format!(
                    "&client_id={}&client_secret={}",
                    form_urlencode(&self.cfg.client_id),
                    form_urlencode(sec)
                ));
            }
            _ => {
                form.push_str(&format!(
                    "&client_id={}",
                    form_urlencode(&self.cfg.client_id)
                ));
            }
        }

        let mut headers = vec![
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ];
        if !basic_hdr.is_empty() {
            headers.push(("Authorization", basic_hdr.as_str()));
        }

        let (status, body) = http_exchange(
            "POST",
            &doc.token_endpoint,
            &headers,
            Some(form.as_bytes()),
            self.cfg.insecure_skip_verify,
        )
        .map_err(|e| OidcError::TokenExchangeFailed(format!("Ошибка обмена кода OIDC: {e}")))?;

        if !(200..300).contains(&status) {
            let detail = serde_json::from_slice::<OAuthErrorPayload>(&body)
                .ok()
                .and_then(|p| p.error_description.or(p.error))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(OidcError::TokenExchangeFailed(format!(
                "Обмен токена OIDC отклонён: {detail}"
            )));
        }

        serde_json::from_slice::<OidcTokenResponse>(&body).map_err(|e| {
            OidcError::TokenExchangeFailed(format!("Некорректный JSON ответа token_endpoint: {e}"))
        })
    }

    fn validate_id_token_claims(
        &self,
        id_token: &str,
        expected_nonce: &str,
        now_secs: u64,
    ) -> Result<Value, OidcError> {
        let mut parts = id_token.split('.');
        let _hdr_b64 = parts
            .next()
            .ok_or_else(|| OidcError::InvalidIdToken("Некорректный формат JWT id_token".into()))?;
        let payload_b64 = parts
            .next()
            .ok_or_else(|| OidcError::InvalidIdToken("Некорректный формат JWT id_token".into()))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| OidcError::InvalidIdToken("Некорректный формат JWT id_token".into()))?;
        if parts.next().is_some() || sig_b64.is_empty() {
            return Err(OidcError::InvalidIdToken(
                "Некорректная структура сегментов JWT id_token".into(),
            ));
        }

        let payload_bytes = base64url_decode(payload_b64)
            .map_err(|e| OidcError::InvalidIdToken(format!("Ошибка Base64URL в id_token: {e}")))?;
        let claims: Value = serde_json::from_slice(&payload_bytes).map_err(|e| {
            OidcError::InvalidIdToken(format!("Некорректный JSON payload в id_token: {e}"))
        })?;

        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        if iss != self.cfg.normalized_issuer() {
            return Err(OidcError::InvalidIdToken(format!(
                "Неверный iss в id_token: '{iss}'"
            )));
        }

        let aud_matches = match claims.get("aud") {
            Some(Value::String(s)) => s == &self.cfg.client_id,
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|a| a == self.cfg.client_id),
            _ => false,
        };
        if !aud_matches {
            return Err(OidcError::InvalidIdToken(
                "client_id отсутствует в списке aud id_token".into(),
            ));
        }

        if let Some(azp) = claims.get("azp").and_then(Value::as_str)
            && azp != self.cfg.client_id
        {
            return Err(OidcError::InvalidIdToken(
                "Claim azp в id_token не совпадает с client_id".into(),
            ));
        }

        let exp = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or_else(|| OidcError::InvalidIdToken("В id_token отсутствует exp".into()))?;
        if now_secs > exp.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) {
            return Err(OidcError::InvalidIdToken(
                "Срок действия id_token истёк".into(),
            ));
        }

        let token_nonce = claims
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcError::InvalidIdToken("В id_token отсутствует nonce".into()))?;
        if !ct_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(OidcError::InvalidIdToken(
                "Несовпадение криптографического nonce в id_token".into(),
            ));
        }

        Ok(claims)
    }

    fn fetch_userinfo(
        &self,
        userinfo_endpoint: &str,
        access_token: &str,
        expected_sub: &str,
    ) -> Result<Value, OidcError> {
        let bearer = format!("Bearer {access_token}");
        let (status, body) = http_exchange(
            "GET",
            userinfo_endpoint,
            &[
                ("Authorization", bearer.as_str()),
                ("Accept", "application/json"),
            ],
            None,
            self.cfg.insecure_skip_verify,
        )
        .map_err(|e| OidcError::UserInfoFailed(format!("Ошибка запроса UserInfo: {e}")))?;

        if !(200..300).contains(&status) {
            return Err(OidcError::UserInfoFailed(format!(
                "UserInfo endpoint вернул HTTP {status}"
            )));
        }

        let info: Value = serde_json::from_slice(&body).map_err(|e| {
            OidcError::UserInfoFailed(format!("Некорректный JSON ответа UserInfo: {e}"))
        })?;

        if let Some(ui_sub) = info.get("sub").and_then(Value::as_str)
            && ui_sub != expected_sub
        {
            return Err(OidcError::UserInfoFailed(
                "Несовпадение sub между id_token и UserInfo (OIDC §5.3.2)".into(),
            ));
        }

        Ok(info)
    }

    fn authorize_and_build_identity(
        &self,
        sub: &str,
        id_claims: &Value,
        userinfo: Option<&Value>,
    ) -> Result<OidcVerifiedIdentity, OidcError> {
        let pick_str = |key: &str| -> Option<String> {
            userinfo
                .and_then(|u| u.get(key))
                .and_then(Value::as_str)
                .or_else(|| id_claims.get(key).and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };

        let email = pick_str("email");
        let email_verified = userinfo
            .and_then(|u| u.get("email_verified"))
            .and_then(Value::as_bool)
            .or_else(|| id_claims.get("email_verified").and_then(Value::as_bool));
        let preferred_username = pick_str("preferred_username");
        let full_name = pick_str("name");

        let mut roles = Vec::new();
        extract_zitadel_and_oidc_roles(id_claims, &mut roles);
        if let Some(ui) = userinfo {
            extract_zitadel_and_oidc_roles(ui, &mut roles);
        }

        if !self.cfg.allowed_roles.is_empty() {
            let matched = roles.iter().find(|r| {
                self.cfg
                    .allowed_roles
                    .iter()
                    .any(|allowed| r.eq_ignore_ascii_case(allowed))
            });
            if matched.is_none() {
                return Err(OidcError::AccessDenied(format!(
                    "Доступ запрещён: требуется роль в {} ({})",
                    self.cfg.provider_name,
                    self.cfg.allowed_roles.join(", ")
                )));
            }
        }

        if !self.cfg.allowed_users.is_empty() {
            let verified_email = if email_verified == Some(false) {
                None
            } else {
                email.as_deref()
            };
            let user_ok = self.cfg.allowed_users.iter().any(|allowed| {
                sub.eq_ignore_ascii_case(allowed)
                    || preferred_username
                        .as_deref()
                        .is_some_and(|u| u.eq_ignore_ascii_case(allowed))
                    || verified_email.is_some_and(|e| e.eq_ignore_ascii_case(allowed))
            });
            if !user_ok {
                return Err(OidcError::AccessDenied(
                    "Доступ запрещён: учётная запись не входит в список операторов Frontier".into(),
                ));
            }
        }

        let mut display = preferred_username
            .or_else(|| email.clone())
            .or(full_name)
            .unwrap_or_else(|| sub.to_string());
        if display.chars().count() > 64 {
            display = display.chars().take(64).collect();
        }

        let mapped_role = map_oidc_roles_to_rbac(&roles).as_str().to_string();

        Ok(OidcVerifiedIdentity {
            username: display,
            sub: sub.to_string(),
            email,
            role: mapped_role,
            roles,
        })
    }
}

/// RFC 6749 §2.3.1 `client_secret_basic` HTTP Basic header (mandated by ZITADEL for IDs containing `@`).
pub fn build_client_secret_basic_header(client_id: &str, client_secret: &str) -> String {
    let creds = format!(
        "{}:{}",
        form_urlencode(client_id),
        form_urlencode(client_secret)
    );
    format!("Basic {}", base64_std_encode(creds.as_bytes()))
}

/// Extracts ZITADEL project role maps (`urn:zitadel:iam:org:project:roles` and
/// `urn:zitadel:iam:org:project:{projectId}:roles`) as well as generic OIDC `roles` / `groups`.
pub fn extract_zitadel_and_oidc_roles(claims: &Value, out: &mut Vec<String>) {
    let Some(obj) = claims.as_object() else {
        return;
    };

    let mut push_unique = |role: &str| {
        let trimmed = role.trim();
        if !trimmed.is_empty() && !out.iter().any(|r| r.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    };

    // First pass: canonical ZITADEL project role claims
    for (key, val) in obj {
        let is_zitadel_roles = key == "urn:zitadel:iam:org:project:roles"
            || key == "urn:zitadel:iam:org:projects:roles"
            || (key.starts_with("urn:zitadel:iam:org:project:") && key.ends_with(":roles"));
        if is_zitadel_roles {
            match val {
                Value::Object(role_map) => {
                    for role_name in role_map.keys() {
                        push_unique(role_name);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            push_unique(s);
                        } else if let Some(m) = item.as_object() {
                            for role_name in m.keys() {
                                push_unique(role_name);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Second pass: generic OIDC roles / groups claims
    for key in ["roles", "groups"] {
        if let Some(val) = obj.get(key) {
            match val {
                Value::Array(items) => {
                    for s in items.iter().filter_map(Value::as_str) {
                        push_unique(s);
                    }
                }
                Value::String(s) => {
                    for part in s.split([',', ' ']) {
                        push_unique(part);
                    }
                }
                _ => {}
            }
        }
    }
}

/// RFC 3986 percent-encoding (`[A-Za-z0-9-._~]` unescaped, all other bytes `%XX`).
pub fn form_urlencode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

pub fn url_percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_percent_decode(k), url_percent_decode(v));
    }
    map
}

pub fn parse_csv_list(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn escape_curl_config_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 4);
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn http_exchange(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    insecure_skip_verify: bool,
) -> Result<(u16, Vec<u8>), String> {
    if let Some(rest) = url.strip_prefix("http://") {
        return http_plain_exchange(method, rest, headers, body);
    }
    if !url.starts_with("https://") {
        return Err("unsupported URL scheme".into());
    }
    https_curl_exchange(method, url, headers, body, insecure_skip_verify)
}

fn https_curl_exchange(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    insecure_skip_verify: bool,
) -> Result<(u16, Vec<u8>), String> {
    https_curl_exchange_with_bin("curl", method, url, headers, body, insecure_skip_verify)
}

fn https_curl_exchange_with_bin(
    curl_bin: &str,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    insecure_skip_verify: bool,
) -> Result<(u16, Vec<u8>), String> {
    let mut cfg_stdin = String::with_capacity(512);
    cfg_stdin.push_str("silent\nshow-error\nmax-time = 10\n");
    if insecure_skip_verify {
        cfg_stdin.push_str("insecure\n");
    }
    cfg_stdin.push_str(&format!(
        "request = \"{}\"\nurl = \"{}\"\n",
        escape_curl_config_value(method),
        escape_curl_config_value(url)
    ));
    for (k, v) in headers {
        cfg_stdin.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_config_value(k),
            escape_curl_config_value(v)
        ));
    }
    if let Some(b) = body {
        let body_str = std::str::from_utf8(b).map_err(|_| "non-UTF8 OIDC request body")?;
        cfg_stdin.push_str(&format!(
            "data-raw = \"{}\"\n",
            escape_curl_config_value(body_str)
        ));
    }
    cfg_stdin.push_str("write-out = \"\\n__FRONTIER_HTTP_STATUS__:%{http_code}\"\n");

    let mut child = Command::new(curl_bin)
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("не удалось запустить curl: {e}"))?;

    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(cfg_stdin.as_bytes())
            .map_err(|e| format!("ошибка передачи конфига в curl: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("ошибка ожидания curl: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(stderr.trim().to_string());
    }

    let marker = b"\n__FRONTIER_HTTP_STATUS__:";
    let Some(pos) = out.stdout.windows(marker.len()).rposition(|w| w == marker) else {
        return Err("не удалось прочитать HTTP-статус от curl".into());
    };
    let code_str = String::from_utf8_lossy(&out.stdout[pos + marker.len()..]);
    let status: u16 = code_str
        .trim()
        .parse()
        .map_err(|_| "некорректный HTTP-статус от curl")?;
    Ok((status, out.stdout[..pos].to_vec()))
}

fn http_plain_exchange(
    method: &str,
    without_scheme: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let (host_port, path) = match without_scheme.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (without_scheme, "/".to_string()),
    };
    if host_port.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid control characters in OIDC HTTP URL".into());
    }
    let connect_target = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let addr = connect_target
        .to_socket_addrs()
        .map_err(|e| format!("DNS error for '{connect_target}': {e}"))?
        .next()
        .ok_or_else(|| format!("empty DNS result for '{connect_target}'"))?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(6))
        .map_err(|e| format!("connect '{addr}' failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(8)));

    let payload = body.unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|_| {
            if !payload.is_empty() {
                stream.write_all(payload)
            } else {
                Ok(())
            }
        })
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write failed: {e}"))?;

    const MAX_OIDC_HTTP_RESP_BYTES: u64 = 262_144;
    let mut resp = Vec::with_capacity(4096);
    stream
        .take(MAX_OIDC_HTTP_RESP_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    if resp.len() as u64 > MAX_OIDC_HTTP_RESP_BYTES {
        return Err("OIDC HTTP response exceeded 256 KiB safety cap".into());
    }

    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&resp[..sep]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid HTTP status line".to_string())?;

    let raw_body = &resp[sep + 4..];
    let is_chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    Ok((status, decoded))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_hex = String::from_utf8_lossy(&data[..pos]);
        let size_part = len_hex.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_part, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if chunk_len == 0 || data.len() < chunk_len {
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zitadel_official_client_secret_basic_vector_and_role_claims() {
        // Official ZITADEL documentation test vector:
        // client_id = "78366401571920522@amce", client_secret = "veryweaksecret!"
        let hdr = build_client_secret_basic_header("78366401571920522@amce", "veryweaksecret!");
        assert_eq!(
            hdr,
            "Basic NzgzNjY0MDE1NzE5MjA1MjIlNDBhbWNlOnZlcnl3ZWFrc2VjcmV0JTIx"
        );

        let sample = serde_json::json!({
            "sub": "223427827918176513",
            "urn:zitadel:iam:org:project:223281986649719041:roles": {
                "frontier-admin": { "223281939119866113": "corp.zitadel.cloud" }
            },
            "urn:zitadel:iam:org:project:roles": [
                { "operator": { "223281939119866113": "corp.zitadel.cloud" } }
            ],
            "groups": ["netops", "FRONTIER-ADMIN"]
        });
        let mut roles = Vec::new();
        extract_zitadel_and_oidc_roles(&sample, &mut roles);
        assert_eq!(roles, vec!["frontier-admin", "operator", "netops"]);

        assert_eq!(
            url_percent_decode("hello+world%40zitadel%21%zz"),
            "hello world@zitadel!%zz"
        );
    }

    #[test]
    fn test_id_token_validation_auth_methods_user_allowlist_and_curl_stdin_bridge() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let client = OidcClient::new(OidcConfig {
            issuer_url: "https://auth.example.com/".into(),
            client_id: "123@frontier".into(),
            client_secret: Some("sec".into()),
            redirect_uri: Some("https://console.example.com/api/auth/oidc/callback".into()),
            post_logout_redirect_uri: None,
            scopes: "".into(),
            provider_name: "".into(),
            token_auth_method: OidcTokenAuthMethod::Auto,
            allowed_roles: vec![],
            allowed_users: vec!["verified@example.com".into()],
            insecure_skip_verify: true,
        })
        .unwrap();

        let mut hdrs = HashMap::new();
        assert_eq!(
            client.resolve_redirect_uri(&hdrs).unwrap(),
            (
                "https://console.example.com/api/auth/oidc/callback".into(),
                true
            )
        );
        hdrs.insert("host".into(), "127.0.0.1:9900".into());

        // Discovery token_endpoint_auth_methods_supported auto-fallback to Post
        let post_only_doc = OidcDiscoveryDoc {
            issuer: "https://auth.example.com".into(),
            authorization_endpoint: "https://auth.example.com/oauth/v2/authorize".into(),
            token_endpoint: "https://auth.example.com/oauth/v2/token".into(),
            userinfo_endpoint: None,
            end_session_endpoint: None,
            token_endpoint_auth_methods_supported: vec!["client_secret_post".into()],
        };
        assert_eq!(
            client.effective_auth_method(&post_only_doc),
            OidcTokenAuthMethod::Post
        );

        // ID token negative & positive validation matrix
        let mk_jwt = |claims: Value| -> String {
            let h = base64url_encode(br#"{"alg":"RS256"}"#);
            let p = base64url_encode(&serde_json::to_vec(&claims).unwrap());
            format!("{h}.{p}.c2ln")
        };

        assert!(client.validate_id_token_claims("bad", "n1", 1000).is_err());
        assert!(
            client
                .validate_id_token_claims("a.b.c.d", "n1", 1000)
                .is_err()
        );
        // Wrong issuer
        assert!(
            client
                .validate_id_token_claims(
                    &mk_jwt(serde_json::json!({
                        "iss": "https://other.example.com",
                        "aud": "123@frontier",
                        "exp": 2000,
                        "nonce": "n1"
                    })),
                    "n1",
                    1000
                )
                .is_err()
        );
        // Wrong audience
        assert!(
            client
                .validate_id_token_claims(
                    &mk_jwt(serde_json::json!({
                        "iss": "https://auth.example.com",
                        "aud": "other-client",
                        "exp": 2000,
                        "nonce": "n1"
                    })),
                    "n1",
                    1000
                )
                .is_err()
        );
        // Wrong azp
        assert!(
            client
                .validate_id_token_claims(
                    &mk_jwt(serde_json::json!({
                        "iss": "https://auth.example.com",
                        "aud": "123@frontier",
                        "azp": "wrong-azp",
                        "exp": 2000,
                        "nonce": "n1"
                    })),
                    "n1",
                    1000
                )
                .is_err()
        );
        // Expired
        assert!(
            client
                .validate_id_token_claims(
                    &mk_jwt(serde_json::json!({
                        "iss": "https://auth.example.com",
                        "aud": "123@frontier",
                        "exp": 900,
                        "nonce": "n1"
                    })),
                    "n1",
                    1000
                )
                .is_err()
        );
        // Wrong nonce
        assert!(
            client
                .validate_id_token_claims(
                    &mk_jwt(serde_json::json!({
                        "iss": "https://auth.example.com",
                        "aud": "123@frontier",
                        "exp": 2000,
                        "nonce": "wrong"
                    })),
                    "n1",
                    1000
                )
                .is_err()
        );
        // Valid string aud
        let ok_claims = client
            .validate_id_token_claims(
                &mk_jwt(serde_json::json!({
                    "iss": "https://auth.example.com/",
                    "aud": "123@frontier",
                    "exp": 2000,
                    "nonce": "n1"
                })),
                "n1",
                1000,
            )
            .unwrap();

        // Unverified email must NOT pass allowed_users email check!
        let unverified_ui = serde_json::json!({
            "email": "verified@example.com",
            "email_verified": false,
            "roles": "admin,operator"
        });
        assert!(
            client
                .authorize_and_build_identity("sub-1", &ok_claims, Some(&unverified_ui))
                .is_err()
        );

        let verified_ui = serde_json::json!({
            "email": "verified@example.com",
            "email_verified": true,
            "name": "A".repeat(90),
            "roles": "frontier-admin,operator"
        });
        let id = client
            .authorize_and_build_identity("sub-1", &ok_claims, Some(&verified_ui))
            .unwrap();
        assert_eq!(id.username, "verified@example.com");
        assert_eq!(id.role, "admin");

        // Mock curl binary verifying stdin config piping (`--config -`)
        let dir = std::env::temp_dir().join(format!("frontier-oidc-curl-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let ok_script = dir.join("mock-curl-ok.sh");
        fs::write(
            &ok_script,
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"ok\":true}\\n__FRONTIER_HTTP_STATUS__:200'\n",
        )
        .unwrap();
        fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(Duration::from_millis(30));

        let (code, payload) = https_curl_exchange_with_bin(
            ok_script.to_str().unwrap(),
            "POST",
            "https://auth.example.com/oauth/v2/token",
            &[("Authorization", "Basic \"test\\\"\\")],
            Some(b"grant_type=authorization_code\r\n"),
            true,
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(payload, br#"{"ok":true}"#);

        let err_script = dir.join("mock-curl-err.sh");
        fs::write(
            &err_script,
            "#!/bin/sh\necho 'tls handshake err' >&2\nexit 60\n",
        )
        .unwrap();
        fs::set_permissions(&err_script, fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            https_curl_exchange_with_bin(
                err_script.to_str().unwrap(),
                "GET",
                "https://auth.example.com/.well-known/openid-configuration",
                &[],
                None,
                false,
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
