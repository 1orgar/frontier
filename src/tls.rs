/// RFC 8701 GREASE value check (`0x0a0a`, `0x1a1a`, ..., `0xfafa`).
#[inline]
pub const fn is_tls_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

/// Zero-allocation JA4-style TLS `ClientHello` anatomy profile for Stealth Anti-Prober Cloaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ja4Anatomy {
    /// Highest negotiated TLS version (`0x0304` for TLS 1.3, `0x0303` for TLS 1.2).
    pub tls_version: u16,
    /// Number of non-GREASE cipher suites offered.
    pub cipher_count: u8,
    /// Number of non-GREASE extensions seen in the parsed slice.
    pub ext_count: u8,
    /// ClientHello `SessionID` length (`32` in modern TLS 1.3 middlebox-compat & Fake-TLS, `0` in raw bots).
    pub session_id_len: u8,
    /// True if RFC 8701 GREASE cipher or extension was observed (Chrome, Safari, iOS, Edge, Fake-TLS).
    pub has_grease: bool,
    /// True if hybrid post-quantum `X25519MLKEM768` (`0x11ec`) or `X25519Kyber768` (`0x6399`) was offered.
    pub has_pq_mlkem: bool,
    /// True if TLS Encrypted Client Hello (`ECH`, `0xfe0d`) extension is present.
    pub has_ech: bool,
    /// True if ALPN extension (`0x0010`) is present.
    pub has_alpn: bool,
    /// True if ALPN advertises `h2`.
    pub has_h2_alpn: bool,
}

impl Ja4Anatomy {
    /// Returns `true` when the `ClientHello` exhibits synthetic active-prober / scanner anatomy
    /// (no GREASE, no PQ, no ECH, empty SessionID, minimal cipher/extension list) even if it carries a valid SNI!
    #[inline]
    pub const fn is_synthetic_prober(self, tls_total_len: u32) -> bool {
        !self.has_grease
            && !self.has_pq_mlkem
            && !self.has_ech
            && self.session_id_len == 0
            && (self.cipher_count <= 4 || (self.ext_count <= 2 && tls_total_len < 240))
    }

    /// Formats a compact 24-byte ASCII JA4 fingerprint badge (`t13d1604h2_gr_pq`) with `0` heap allocations.
    pub fn format_tag(self, has_sni: bool, out: &mut [u8; 24]) -> u8 {
        const DEC: &[u8; 10] = b"0123456789";
        out[0] = b't';
        let (v1, v2) = match self.tls_version {
            0x0304 => (b'1', b'3'),
            0x0303 => (b'1', b'2'),
            0x0302 => (b'1', b'1'),
            _ => (b'1', b'0'),
        };
        out[1] = v1;
        out[2] = v2;
        out[3] = if has_sni { b'd' } else { b'i' };
        let cc = self.cipher_count.min(99);
        out[4] = DEC[(cc / 10) as usize];
        out[5] = DEC[(cc % 10) as usize];
        let ec = self.ext_count.min(99);
        out[6] = DEC[(ec / 10) as usize];
        out[7] = DEC[(ec % 10) as usize];
        if self.has_h2_alpn {
            out[8] = b'h';
            out[9] = b'2';
        } else if self.has_alpn {
            out[8] = b'h';
            out[9] = b'1';
        } else {
            out[8] = b'0';
            out[9] = b'0';
        }
        let mut w = 10usize;
        if self.has_grease && w + 3 <= 24 {
            out[w..w + 3].copy_from_slice(b"_gr");
            w += 3;
        }
        if self.has_pq_mlkem && w + 3 <= 24 {
            out[w..w + 3].copy_from_slice(b"_pq");
            w += 3;
        }
        if self.has_ech && w + 4 <= 24 {
            out[w..w + 4].copy_from_slice(b"_ech");
            w += 4;
        }
        if self.is_synthetic_prober(200) && w + 4 <= 24 {
            out[w..w + 4].copy_from_slice(b"_bot");
            w += 4;
        }
        w as u8
    }
}

/// Zero-allocation parsed metadata from an initial (possibly truncated) TLS `ClientHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHelloInfo<'a> {
    /// Full TLS record size on the wire (`5 + record_len`).
    pub tls_total_len: u32,
    /// Extracted ASCII SNI hostname slice (`0` heap allocations).
    pub sni: Option<&'a str>,
    /// Exact `[start, end)` byte offset of the SNI hostname within the input `payload` slice.
    pub sni_span: Option<(usize, usize)>,
    /// True if ALPN extension advertises HTTP/2 (`h2`).
    pub has_h2_alpn: bool,
    /// True if `payload` ended before the declared TLS record / extensions block completed.
    pub is_truncated: bool,
    /// Zero-allocation JA4 TLS anatomy metadata.
    pub ja4: Ja4Anatomy,
    /// When `is_truncated` is `true`, optional `(next_ext_pos, ext_block_end)` relative to `payload`
    /// allowing zero-allocation tail extension continuation (`ALPN h2` / `ECH` / `JA4`) in Segment 2+.
    pub next_ext_bounds: Option<(usize, usize)>,
}

/// Streaming zero-allocation classification of an initial TCP payload prefix on `:443`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsStreamOutcome<'a> {
    /// Either `SNI` was already located, or the entire `ClientHello` record arrived completely.
    Complete(ClientHelloInfo<'a>),
    /// Valid TLS `ClientHello` prefix, but truncated before `SNI` and before `tls_total_len`.
    /// When `next_ext_bounds` is `Some((next_ext_pos, ext_block_end))`, a large preceding
    /// extension (e.g. 1216B `X25519MLKEM768` `key_share`) can be skipped across TCP segments.
    NeedMoreBytes {
        tls_total_len: u32,
        next_ext_bounds: Option<(usize, usize)>,
        partial_ja4: Ja4Anatomy,
    },
    /// Payload is definitively NOT a TLS 1.0–1.3 `ClientHello`.
    NotTlsClientHello,
}

/// Truncation-tolerant zero-allocation TLS 1.0–1.3 `ClientHello` parser (ФТ-3).
///
/// Safely extracts `tls_total_len`, `sni`, and `sni_span` even when a 1534-byte
/// post-quantum `X25519MLKEM768` ClientHello arrives truncated at `1200` bytes.
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<ClientHelloInfo<'_>> {
    match parse_tls_client_hello_streaming(payload) {
        TlsStreamOutcome::Complete(info) => Some(info),
        TlsStreamOutcome::NeedMoreBytes {
            tls_total_len,
            next_ext_bounds,
            partial_ja4,
        } if payload.len() >= 43 => Some(ClientHelloInfo {
            tls_total_len,
            sni: None,
            sni_span: None,
            has_h2_alpn: partial_ja4.has_h2_alpn,
            is_truncated: true,
            ja4: partial_ja4,
            next_ext_bounds,
        }),
        _ => None,
    }
}

/// Streaming-aware TLS 1.0–1.3 `ClientHello` parser supporting arbitrary `1..N` byte TCP splits
/// as well as multi-segment post-quantum `ClientHello`s with permuted extension order.
pub fn parse_tls_client_hello_streaming(payload: &[u8]) -> TlsStreamOutcome<'_> {
    if payload.is_empty() {
        return TlsStreamOutcome::NeedMoreBytes {
            tls_total_len: 0,
            next_ext_bounds: None,
            partial_ja4: Ja4Anatomy::default(),
        };
    }
    if payload[0] != 0x16 {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    if payload.len() >= 2 && payload[1] != 0x03 {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    if payload.len() >= 3 && !(0x01..=0x04).contains(&payload[2]) {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    if payload.len() < 5 {
        return TlsStreamOutcome::NeedMoreBytes {
            tls_total_len: 0,
            next_ext_bounds: None,
            partial_ja4: Ja4Anatomy::default(),
        };
    }

    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as u32;
    if !(38..=16_384).contains(&record_len) {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    let tls_total_len = 5 + record_len;

    if payload.len() >= 6 && payload[5] != 0x01 {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    if payload.len() >= 11 && (payload[9] != 0x03 || !(0x01..=0x04).contains(&payload[10])) {
        return TlsStreamOutcome::NotTlsClientHello;
    }
    if payload.len() < 43 {
        return TlsStreamOutcome::NeedMoreBytes {
            tls_total_len,
            next_ext_bounds: None,
            partial_ja4: Ja4Anatomy::default(),
        };
    }

    let client_ver = u16::from_be_bytes([payload[9], payload[10]]);
    let mut ja4 = Ja4Anatomy {
        tls_version: client_ver,
        ..Ja4Anatomy::default()
    };

    let record_truncated = payload.len() < tls_total_len as usize;
    let mut pos = 43usize; // 9 + 2 (ClientVersion) + 32 (Random)
    let logical_end = (tls_total_len as usize).min(payload.len());

    if pos >= logical_end {
        return if record_truncated {
            TlsStreamOutcome::NeedMoreBytes {
                tls_total_len,
                next_ext_bounds: None,
                partial_ja4: ja4,
            }
        } else {
            TlsStreamOutcome::Complete(ClientHelloInfo {
                tls_total_len,
                sni: None,
                sni_span: None,
                has_h2_alpn: false,
                is_truncated: false,
                ja4,
                next_ext_bounds: None,
            })
        };
    }

    // SessionID
    let sid_len = payload[pos] as usize;
    ja4.session_id_len = sid_len.min(255) as u8;
    pos = pos.saturating_add(1).saturating_add(sid_len);
    if pos + 2 > logical_end {
        return truncated_or_complete_empty(tls_total_len, record_truncated, ja4);
    }

    // CipherSuites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    let cs_start = pos + 2;
    let cs_avail = cs_start.saturating_add(cs_len).min(logical_end);
    let mut c_off = cs_start;
    while c_off + 2 <= cs_avail {
        let suite = u16::from_be_bytes([payload[c_off], payload[c_off + 1]]);
        if is_tls_grease(suite) {
            ja4.has_grease = true;
        } else {
            ja4.cipher_count = ja4.cipher_count.saturating_add(1);
        }
        c_off += 2;
    }
    pos = pos.saturating_add(2).saturating_add(cs_len);
    if pos + 1 > logical_end {
        return truncated_or_complete_empty(tls_total_len, record_truncated, ja4);
    }

    // CompressionMethods
    let comp_len = payload[pos] as usize;
    pos = pos.saturating_add(1).saturating_add(comp_len);
    if pos + 2 > logical_end {
        return truncated_or_complete_empty(tls_total_len, record_truncated, ja4);
    }

    // Extensions block
    let ext_block_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let declared_ext_end = pos
        .saturating_add(ext_block_len)
        .min(tls_total_len as usize);

    scan_tls_extensions_slice_with_tail(payload, pos, declared_ext_end, tls_total_len, ja4, &[])
}

/// Resumes scanning a TLS `ClientHello` extensions block inside a subsequent TCP segment
/// starting at `ext_slice_offset` up to `ext_slice_end` (`0` heap allocations).
pub fn resume_tls_extensions_streaming(
    segment_payload: &[u8],
    ext_slice_offset: usize,
    ext_slice_end: usize,
    tls_total_len: u32,
) -> TlsStreamOutcome<'_> {
    let ja4 = Ja4Anatomy {
        tls_version: 0x0304,
        has_pq_mlkem: true,
        session_id_len: 32,
        cipher_count: 16,
        ..Ja4Anatomy::default()
    };
    resume_tls_extensions_with_ja4(
        segment_payload,
        ext_slice_offset,
        ext_slice_end,
        tls_total_len,
        ja4,
        &[],
    )
}

/// Maximum inline stitch buffer for a split TLS extension header or compact metadata extension (`ALPN`, `supported_versions`, `supported_groups`).
pub const MAX_TLS_TAIL_STITCH: usize = 32;

/// Resumes scanning a multi-segment TLS `ClientHello` extensions block (`0` heap allocations),
/// preserving `partial_ja4` accumulated in earlier TCP segments and stitching an optional `1..=31`
/// byte split extension prefix (`tail_hdr`) across segment boundaries.
pub fn resume_tls_extensions_with_ja4<'a>(
    segment_payload: &'a [u8],
    ext_slice_offset: usize,
    ext_slice_end: usize,
    tls_total_len: u32,
    partial_ja4: Ja4Anatomy,
    tail_hdr: &[u8],
) -> TlsStreamOutcome<'a> {
    scan_tls_extensions_slice_with_tail(
        segment_payload,
        ext_slice_offset,
        ext_slice_end,
        tls_total_len,
        partial_ja4,
        tail_hdr,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn inspect_complete_tls_ext_body<'a>(
    buf: &'a [u8],
    ext_type: u16,
    ext_len: usize,
    body_start: usize,
    next_ext: usize,
    sni: &mut Option<&'a str>,
    sni_span: &mut Option<(usize, usize)>,
    has_h2_alpn: &mut bool,
    ja4: &mut Ja4Anatomy,
) {
    if ext_type == 0x0000 && ext_len >= 5 && sni.is_none() {
        let list_len = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]) as usize;
        if 2 + list_len <= ext_len && buf[body_start + 2] == 0x00 {
            let name_len = u16::from_be_bytes([buf[body_start + 3], buf[body_start + 4]]) as usize;
            let name_start = body_start + 5;
            let name_end = name_start + name_len;
            if 5 + name_len <= ext_len && name_len > 0 {
                let slice = &buf[name_start..name_end];
                if slice.is_ascii()
                    && let Ok(host) = std::str::from_utf8(slice)
                {
                    *sni = Some(host);
                    *sni_span = Some((name_start, name_end));
                }
            }
        }
    } else if ext_type == 0x0010 && ext_len >= 3 {
        ja4.has_alpn = true;
        let list_len = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]) as usize;
        let mut p = body_start + 2;
        let p_end = (body_start + 2 + list_len).min(next_ext);
        while p < p_end {
            let proto_len = buf[p] as usize;
            p += 1;
            if p + proto_len > p_end {
                break;
            }
            if &buf[p..p + proto_len] == b"h2" {
                *has_h2_alpn = true;
                ja4.has_h2_alpn = true;
            }
            p += proto_len;
        }
    } else if ext_type == 0x002b && ext_len >= 3 {
        let list_len = buf[body_start] as usize;
        let mut p = body_start + 1;
        let p_end = (body_start + 1 + list_len).min(next_ext);
        while p + 2 <= p_end {
            let v = u16::from_be_bytes([buf[p], buf[p + 1]]);
            if is_tls_grease(v) {
                ja4.has_grease = true;
            } else if v > ja4.tls_version {
                ja4.tls_version = v;
            }
            p += 2;
        }
    } else if ext_type == 0x000a && ext_len >= 4 {
        let list_len = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]) as usize;
        let mut p = body_start + 2;
        let p_end = (body_start + 2 + list_len).min(next_ext);
        while p + 2 <= p_end {
            let g = u16::from_be_bytes([buf[p], buf[p + 1]]);
            if is_tls_grease(g) {
                ja4.has_grease = true;
            } else if g == 0x11ec || g == 0x6399 {
                ja4.has_pq_mlkem = true;
            }
            p += 2;
        }
    }
}

fn scan_tls_extensions_slice_with_tail<'a>(
    buf: &'a [u8],
    mut pos: usize,
    declared_ext_end: usize,
    tls_total_len: u32,
    mut ja4: Ja4Anatomy,
    tail_hdr: &[u8],
) -> TlsStreamOutcome<'a> {
    let avail_end = declared_ext_end.min(buf.len());
    let mut sni: Option<&'a str> = None;
    let mut sni_span: Option<(usize, usize)> = None;
    let mut has_h2_alpn = ja4.has_h2_alpn;
    let mut hit_truncation = buf.len() < declared_ext_end;
    let mut next_ext_bounds: Option<(usize, usize)> = None;
    let mut broke_mid_body = false;

    if !tail_hdr.is_empty() {
        if tail_hdr.len() >= MAX_TLS_TAIL_STITCH {
            return TlsStreamOutcome::NotTlsClientHello;
        }
        let need_for_hdr = 4usize.saturating_sub(tail_hdr.len());
        if pos.saturating_add(need_for_hdr) > avail_end {
            return TlsStreamOutcome::NeedMoreBytes {
                tls_total_len,
                next_ext_bounds: None,
                partial_ja4: ja4,
            };
        }
        let mut hdr = [0u8; 4];
        let from_tail = tail_hdr.len().min(4);
        hdr[..from_tail].copy_from_slice(&tail_hdr[..from_tail]);
        if from_tail < 4 {
            hdr[from_tail..4].copy_from_slice(&buf[pos..pos + (4 - from_tail)]);
        }
        let ext_type = u16::from_be_bytes([hdr[0], hdr[1]]);
        let ext_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let total_ext_len = 4usize.saturating_add(ext_len);
        if total_ext_len < tail_hdr.len() {
            return TlsStreamOutcome::NotTlsClientHello;
        }
        let rem_total = total_ext_len - tail_hdr.len();
        let next_ext = pos.saturating_add(rem_total);

        if is_tls_grease(ext_type) {
            ja4.has_grease = true;
        } else {
            ja4.ext_count = ja4.ext_count.saturating_add(1);
        }
        if ext_type == 0xfe0d {
            ja4.has_ech = true;
        }

        if total_ext_len <= MAX_TLS_TAIL_STITCH && next_ext <= avail_end {
            let mut stitched = [0u8; MAX_TLS_TAIL_STITCH];
            stitched[..tail_hdr.len()].copy_from_slice(tail_hdr);
            stitched[tail_hdr.len()..total_ext_len].copy_from_slice(&buf[pos..next_ext]);
            if ext_type == 0x0033 && total_ext_len >= 8 {
                let group = u16::from_be_bytes([stitched[6], stitched[7]]);
                if group == 0x11ec || group == 0x6399 {
                    ja4.has_pq_mlkem = true;
                }
            }
            let mut dummy_sni: Option<&str> = None;
            let mut dummy_span: Option<(usize, usize)> = None;
            inspect_complete_tls_ext_body(
                &stitched[..total_ext_len],
                ext_type,
                ext_len,
                4,
                total_ext_len,
                &mut dummy_sni,
                &mut dummy_span,
                &mut has_h2_alpn,
                &mut ja4,
            );
            pos = next_ext;
        } else if tail_hdr.len() <= 4 {
            let body_start = pos + (4 - tail_hdr.len());
            if ext_type == 0x0033 && body_start + 4 <= avail_end {
                let group = u16::from_be_bytes([buf[body_start + 2], buf[body_start + 3]]);
                if group == 0x11ec || group == 0x6399 {
                    ja4.has_pq_mlkem = true;
                }
            }
            if next_ext > avail_end {
                hit_truncation = true;
                broke_mid_body = true;
                if next_ext <= declared_ext_end && ext_type != 0x0000 {
                    next_ext_bounds = Some((next_ext, declared_ext_end));
                }
                pos = avail_end;
            } else {
                inspect_complete_tls_ext_body(
                    buf,
                    ext_type,
                    ext_len,
                    body_start,
                    next_ext,
                    &mut sni,
                    &mut sni_span,
                    &mut has_h2_alpn,
                    &mut ja4,
                );
                pos = next_ext;
            }
        } else if next_ext > avail_end {
            hit_truncation = true;
            broke_mid_body = true;
            if next_ext <= declared_ext_end && ext_type != 0x0000 {
                next_ext_bounds = Some((next_ext, declared_ext_end));
            }
            pos = avail_end;
        } else {
            pos = next_ext;
        }
    }

    while !broke_mid_body && pos + 4 <= avail_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        let body_start = pos + 4;
        let next_ext = body_start.saturating_add(ext_len);

        // If a compact metadata extension (`ALPN`, `supported_versions`, `supported_groups`, `<= 32 B`)
        // is split mid-body across TCP segments, defer it intact into `tail_hdr` (`1..=31 B`) so
        // Segment 2 stitches and parses its complete body without losing `h2`!
        if next_ext > avail_end
            && next_ext <= declared_ext_end
            && 4usize.saturating_add(ext_len) <= MAX_TLS_TAIL_STITCH
            && matches!(ext_type, 0x0010 | 0x002b | 0x000a)
        {
            hit_truncation = true;
            broke_mid_body = true;
            next_ext_bounds = Some((pos, declared_ext_end));
            break;
        }

        if is_tls_grease(ext_type) {
            ja4.has_grease = true;
        } else {
            ja4.ext_count = ja4.ext_count.saturating_add(1);
        }
        if ext_type == 0xfe0d {
            ja4.has_ech = true;
        }

        // Check post-quantum X25519MLKEM768 (0x11ec) / Kyber768 (0x6399) even if key_share body is truncated
        if ext_type == 0x0033 && body_start + 4 <= avail_end {
            let group = u16::from_be_bytes([buf[body_start + 2], buf[body_start + 3]]);
            if group == 0x11ec || group == 0x6399 {
                ja4.has_pq_mlkem = true;
            }
        }

        if next_ext > avail_end {
            // Best-effort prefix scan of oversized (>32B) truncated ALPN list before skipping remainder
            if ext_type == 0x0010 && body_start + 3 <= avail_end {
                ja4.has_alpn = true;
                let list_len = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]) as usize;
                let mut p = body_start + 2;
                let p_end = (body_start + 2 + list_len).min(avail_end);
                while p < p_end {
                    let proto_len = buf[p] as usize;
                    p += 1;
                    if p + proto_len > p_end {
                        break;
                    }
                    if &buf[p..p + proto_len] == b"h2" {
                        has_h2_alpn = true;
                        ja4.has_h2_alpn = true;
                    }
                    p += proto_len;
                }
            }
            hit_truncation = true;
            broke_mid_body = true;
            if next_ext <= declared_ext_end && ext_type != 0x0000 {
                // Non-SNI oversized extension (e.g. X25519MLKEM768 key_share 0x0033):
                // caller can skip straight to `next_ext` in the next TCP segment!
                next_ext_bounds = Some((next_ext, declared_ext_end));
            }
            break;
        }

        inspect_complete_tls_ext_body(
            buf,
            ext_type,
            ext_len,
            body_start,
            next_ext,
            &mut sni,
            &mut sni_span,
            &mut has_h2_alpn,
            &mut ja4,
        );

        pos = next_ext;
    }

    if !broke_mid_body && pos < declared_ext_end {
        hit_truncation = true;
        if next_ext_bounds.is_none() {
            next_ext_bounds = Some((pos, declared_ext_end));
        }
    }

    if sni.is_some() || !hit_truncation {
        TlsStreamOutcome::Complete(ClientHelloInfo {
            tls_total_len,
            sni,
            sni_span,
            has_h2_alpn,
            is_truncated: hit_truncation,
            ja4,
            next_ext_bounds,
        })
    } else {
        TlsStreamOutcome::NeedMoreBytes {
            tls_total_len,
            next_ext_bounds,
            partial_ja4: ja4,
        }
    }
}

#[inline]
fn truncated_or_complete_empty(
    tls_total_len: u32,
    record_truncated: bool,
    ja4: Ja4Anatomy,
) -> TlsStreamOutcome<'static> {
    if record_truncated {
        TlsStreamOutcome::NeedMoreBytes {
            tls_total_len,
            next_ext_bounds: None,
            partial_ja4: ja4,
        }
    } else {
        TlsStreamOutcome::Complete(ClientHelloInfo {
            tls_total_len,
            sni: None,
            sni_span: None,
            has_h2_alpn: false,
            is_truncated: false,
            ja4,
            next_ext_bounds: None,
        })
    }
}

/// Inspects an outbound server payload to verify if it begins with a TLS `ServerHello` record
/// (`0x16, 0x03, 0x01..=0x04, len_hi, len_lo, 0x02`), returning the first TLS record's byte length.
#[inline]
pub fn inspect_tls_server_hello(payload: &[u8]) -> Option<usize> {
    if payload.len() < 11 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 || !(0x01..=0x04).contains(&payload[2]) {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if !(38..=16_384).contains(&rec_len) || payload[5] != 0x02 {
        return None;
    }
    Some(5 + rec_len)
}

/// Zero-allocation case-insensitive SNI matcher supporting exact match (`"example.com"`),
/// subdomain wildcard (`"*.example.com"`), and catch-all (`"*"`).
#[inline]
pub fn sni_matches_domain(sni: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if sni.len() <= suffix.len() + 1 {
            return false;
        }
        let dot_idx = sni.len() - suffix.len() - 1;
        return sni.as_bytes()[dot_idx] == b'.' && sni[dot_idx + 1..].eq_ignore_ascii_case(suffix);
    }
    sni.eq_ignore_ascii_case(pat)
}

/// Evaluates whether an extracted `sni` should enter the `Desync` pipeline or take immediate
/// kernel `FastPathBypass` (`ct_bypass_mark`), honoring explicit `bypass_sni_domains` first.
pub fn should_desync_sni(
    sni: Option<&str>,
    bypass_domains: &[String],
    desync_domains: &[String],
) -> bool {
    let Some(host) = sni else {
        return false;
    };
    if bypass_domains.iter().any(|b| sni_matches_domain(host, b)) {
        return false;
    }
    desync_domains.iter().any(|d| sni_matches_domain(host, d))
}

/// Test/benchmark helper constructing realistic TLS 1.3 ClientHello records
/// (including hybrid post-quantum `X25519MLKEM768` group `0x11ec` of 1534 bytes or classic 517 bytes).
pub fn build_client_hello_fixture(sni: &str, include_h2_alpn: bool, target_len: usize) -> Vec<u8> {
    build_client_hello_fixture_internal(sni, include_h2_alpn, target_len, false)
}

/// Constructs a BoringSSL/Chrome-style permuted post-quantum `ClientHello` where the 1216-byte
/// `X25519MLKEM768` `key_share` precedes `server_name` (pushing `SNI` past byte `1340`).
pub fn build_permuted_pq_client_hello_fixture(
    sni: &str,
    include_h2_alpn: bool,
    target_len: usize,
) -> Vec<u8> {
    build_client_hello_fixture_internal(sni, include_h2_alpn, target_len.max(1500), true)
}

/// Constructs a realistic `1600..2200 B` post-quantum `ClientHello` where `SNI` appears early in
/// Segment 1 (near byte `125`), followed by the 1216-byte `X25519MLKEM768` `key_share`, pushing
/// `ALPN (h2)` and optional `ECH (0xfe0d)` past byte `1380` into TCP Segment 2.
pub fn build_pq_client_hello_tail_alpn_fixture(
    sni: &str,
    include_h2_alpn: bool,
    include_ech: bool,
    target_len: usize,
) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let eff_target = target_len.max(1620);
    let mut extensions = Vec::with_capacity(eff_target);

    // 0. GREASE extension (0x2a2a)
    extensions.extend_from_slice(&[0x2a, 0x2a, 0x00, 0x00]);
    // 1. supported_versions (0x002b)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // 2. server_name (0x0000) in Segment 1
    let sni_list_len = (1 + 2 + sni_bytes.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_len.to_be_bytes());
    extensions.extend_from_slice(&sni_list_len.to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // 3. 1216-byte X25519MLKEM768 key_share (0x0033) spanning across Segment 1 -> Segment 2
    let ke_len = 1216u16;
    let ks_client_len = 2 + 2 + ke_len;
    let ks_ext_len = 2 + ks_client_len;
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&ks_ext_len.to_be_bytes());
    extensions.extend_from_slice(&ks_client_len.to_be_bytes());
    extensions.extend_from_slice(&0x11ecu16.to_be_bytes());
    extensions.extend_from_slice(&ke_len.to_be_bytes());
    extensions.extend((0..ke_len as usize).map(|i| ((i * 37 + 13) & 0xFF) as u8));

    // 4. Tail ALPN (0x0010) in Segment 2
    if include_h2_alpn {
        let alpn_body = b"\x02h2\x08http/1.1";
        let list_len = alpn_body.len() as u16;
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        extensions.extend_from_slice(&(2 + list_len).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.extend_from_slice(alpn_body);
    }

    // 5. Optional ECH outer extension (0xfe0d) in Segment 2
    if include_ech {
        let ech_body = [0x00u8; 32];
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&(ech_body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ech_body);
    }

    let base_prefix = 114usize;
    let after_tail = base_prefix + extensions.len();
    if eff_target >= after_tail + 4 {
        let pad_len = eff_target - after_tail - 4;
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&(pad_len as u16).to_be_bytes());
        extensions.resize(extensions.len() + pad_len, 0x00);
    }

    let mut body = Vec::with_capacity(eff_target);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(32);
    body.extend_from_slice(&[0x77; 32]);
    body.extend_from_slice(&32u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b].repeat(4));
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len() as u32;
    let record_len = (4 + body.len()) as u16;
    let mut record = Vec::with_capacity(5 + record_len as usize);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&record_len.to_be_bytes());
    record.push(0x01);
    record.push(((hs_len >> 16) & 0xFF) as u8);
    record.push(((hs_len >> 8) & 0xFF) as u8);
    record.push((hs_len & 0xFF) as u8);
    record.extend_from_slice(&body);
    record
}

fn build_client_hello_fixture_internal(
    sni: &str,
    include_h2_alpn: bool,
    target_len: usize,
    key_share_before_sni: bool,
) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut extensions = Vec::with_capacity(target_len);

    // 1. supported_versions (0x002b)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let emit_key_share = |ext: &mut Vec<u8>| {
        let ke_len = 1216u16;
        let ks_client_len = 2 + 2 + ke_len;
        let ks_ext_len = 2 + ks_client_len;
        ext.extend_from_slice(&0x0033u16.to_be_bytes());
        ext.extend_from_slice(&ks_ext_len.to_be_bytes());
        ext.extend_from_slice(&ks_client_len.to_be_bytes());
        ext.extend_from_slice(&0x11ecu16.to_be_bytes()); // X25519MLKEM768
        ext.extend_from_slice(&ke_len.to_be_bytes());
        ext.extend((0..ke_len as usize).map(|i| ((i * 37 + 13) & 0xFF) as u8));
    };

    if key_share_before_sni {
        emit_key_share(&mut extensions);
    }

    // 2. server_name (0x0000)
    let sni_list_len = (1 + 2 + sni_bytes.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_len.to_be_bytes());
    extensions.extend_from_slice(&sni_list_len.to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // 3. ALPN (0x0010)
    if include_h2_alpn {
        let alpn_body = b"\x02h2\x08http/1.1";
        let list_len = alpn_body.len() as u16;
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        extensions.extend_from_slice(&(2 + list_len).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.extend_from_slice(alpn_body);
    }

    let base_prefix = 114usize;
    let current = base_prefix + extensions.len();

    if target_len > current + 8 {
        let rem = target_len - current;
        if !key_share_before_sni && rem >= 1224 {
            emit_key_share(&mut extensions);
        }

        let after_ks = base_prefix + extensions.len();
        if target_len >= after_ks + 4 {
            let pad_len = target_len - after_ks - 4;
            extensions.extend_from_slice(&0x0015u16.to_be_bytes()); // TLS padding
            extensions.extend_from_slice(&(pad_len as u16).to_be_bytes());
            extensions.resize(extensions.len() + pad_len, 0x00);
        }
    }

    let mut body = Vec::with_capacity(target_len);
    body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
    body.extend_from_slice(&[0x42; 32]); // Random
    body.push(32); // SessionID len
    body.extend_from_slice(&[0x77; 32]);
    body.extend_from_slice(&32u16.to_be_bytes()); // 16 cipher suites (32B)
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b].repeat(4));
    body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len() as u32;
    let record_len = (4 + body.len()) as u16;
    let mut record = Vec::with_capacity(5 + record_len as usize);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&record_len.to_be_bytes());
    record.push(0x01);
    record.push(((hs_len >> 16) & 0xFF) as u8);
    record.push(((hs_len >> 8) & 0xFF) as u8);
    record.push((hs_len & 0xFF) as u8);
    record.extend_from_slice(&body);
    record
}

/// Test/benchmark helper constructing a realistic TLS 1.3 `ServerHello + CCS + AppData` flight.
pub fn build_server_hello_flight_fixture(total_len: usize) -> Vec<u8> {
    let sh_body_len = 86usize;
    let sh_rec_len = (4 + sh_body_len) as u16;
    let mut out = Vec::with_capacity(total_len.max(160));
    // 1. ServerHello record (95B)
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&sh_rec_len.to_be_bytes());
    out.push(0x02); // ServerHello
    out.extend_from_slice(&[0x00, 0x00, sh_body_len as u8]);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend((0..sh_body_len - 2).map(|i| ((i * 29 + 7) & 0xFF) as u8));

    // 2. ChangeCipherSpec record (6B)
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // 3. ApplicationData record (encrypted extensions + certificate flight)
    let app_len = total_len.saturating_sub(out.len() + 5).max(48);
    out.extend_from_slice(&[0x17, 0x03, 0x03]);
    out.extend_from_slice(&(app_len as u16).to_be_bytes());
    out.extend((0..app_len).map(|i| ((i * 53 + 11) & 0xFF) as u8));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_1534b_mlkem_truncated_at_1200_and_517b_classic() {
        let pq_ch = build_client_hello_fixture("example.com", true, 1534);
        assert_eq!(pq_ch.len(), 1534);

        let truncated_1200 = &pq_ch[..1200];
        let info = parse_tls_client_hello(truncated_1200).expect("must parse 1200B slice");
        assert_eq!(info.tls_total_len, 1534);
        assert_eq!(info.sni, Some("example.com"));
        assert!(info.has_h2_alpn);
        assert!(info.is_truncated);
        let (s, e) = info.sni_span.expect("must return exact SNI span");
        assert_eq!(&truncated_1200[s..e], b"example.com");

        let classic = build_client_hello_fixture("example.com", false, 517);
        assert_eq!(classic.len(), 517);
        let info_517 = parse_tls_client_hello(&classic).expect("must parse 517B ClientHello");
        assert_eq!(info_517.tls_total_len, 517);
        assert_eq!(info_517.sni, Some("example.com"));
        assert!(!info_517.has_h2_alpn);
        assert!(!info_517.is_truncated);

        // Permuted PQ ClientHello (1216B key_share BEFORE SNI) split at 1200B:
        let permuted = build_permuted_pq_client_hello_fixture("ws.example.com", true, 1600);
        match parse_tls_client_hello_streaming(&permuted[..1200]) {
            TlsStreamOutcome::NeedMoreBytes {
                tls_total_len,
                next_ext_bounds: Some((next_ext, ext_end)),
                partial_ja4,
            } => {
                assert_eq!(tls_total_len, 1600);
                // Resume in Segment 2 (`permuted[1200..]`) without buffering the 1216B key_share!
                let seg2 = &permuted[1200..];
                let resumed = resume_tls_extensions_with_ja4(
                    seg2,
                    next_ext - 1200,
                    ext_end - 1200,
                    tls_total_len,
                    partial_ja4,
                    &[],
                );
                let TlsStreamOutcome::Complete(info2) = resumed else {
                    panic!("must complete SNI extraction in segment 2");
                };
                assert_eq!(info2.sni, Some("ws.example.com"));
                assert!(info2.has_h2_alpn);
            }
            other => panic!("expected NeedMoreBytes with skip bounds, got {other:?}"),
        }

        let sh = build_server_hello_flight_fixture(320);
        assert_eq!(inspect_tls_server_hello(&sh), Some(95));
    }

    #[test]
    fn test_pq_client_hello_sni_in_seg1_tail_alpn_and_ech_in_seg2_every_split_byte() {
        let pq = build_pq_client_hello_tail_alpn_fixture("ha.example.com", true, true, 1680);
        let full_info = parse_tls_client_hello(&pq).expect("full PQ ClientHello must parse");
        assert_eq!(full_info.sni, Some("ha.example.com"));
        assert!(full_info.has_h2_alpn);
        assert!(full_info.ja4.has_ech);
        assert!(full_info.ja4.has_pq_mlkem);
        assert!(full_info.ja4.has_grease);

        // Test EVERY byte split from 200 (right after SNI) up to 1679 (covers mid-key_share body,
        // exact extension boundary before ALPN/ECH, and 1..=3 byte split [ext_type, ext_len] headers!)
        for split in 200..pq.len() {
            let seg1 = &pq[..split];
            let seg2 = &pq[split..];
            let TlsStreamOutcome::Complete(info1) = parse_tls_client_hello_streaming(seg1) else {
                panic!("SNI is at byte ~125 so split={split} must return Complete on Seg 1");
            };
            assert_eq!(info1.sni, Some("ha.example.com"));
            assert!(info1.is_truncated);

            let (final_h2, final_ja4) = if let Some((n_off, n_end)) = info1.next_ext_bounds {
                if n_off >= seg1.len() {
                    let rel_start = n_off - seg1.len();
                    let rel_end = n_end - seg1.len();
                    match resume_tls_extensions_with_ja4(
                        seg2,
                        rel_start,
                        rel_end,
                        info1.tls_total_len,
                        info1.ja4,
                        &[],
                    ) {
                        TlsStreamOutcome::Complete(info2) => {
                            (info1.has_h2_alpn || info2.has_h2_alpn, info2.ja4)
                        }
                        other => panic!("split={split} body/boundary resume failed: {other:?}"),
                    }
                } else {
                    let tail_hdr = &seg1[n_off..];
                    assert!(
                        (1..MAX_TLS_TAIL_STITCH).contains(&tail_hdr.len()),
                        "split={split} invalid tail_hdr len={}",
                        tail_hdr.len()
                    );
                    let rel_end = n_end - seg1.len();
                    match resume_tls_extensions_with_ja4(
                        seg2,
                        0,
                        rel_end,
                        info1.tls_total_len,
                        info1.ja4,
                        tail_hdr,
                    ) {
                        TlsStreamOutcome::Complete(info2) => {
                            (info1.has_h2_alpn || info2.has_h2_alpn, info2.ja4)
                        }
                        other => panic!("split={split} header-stitch resume failed: {other:?}"),
                    }
                }
            } else {
                (info1.has_h2_alpn, info1.ja4)
            };

            assert!(final_h2, "split={split} lost ALPN h2");
            assert!(final_ja4.has_h2_alpn, "split={split} lost JA4 h2");
            assert!(final_ja4.has_ech, "split={split} lost JA4 ECH");
            assert_eq!(
                final_ja4, full_info.ja4,
                "split={split} JA4 anatomy diverged from single-buffer parse"
            );
        }
    }

    #[test]
    fn test_truncation_every_byte_0_to_300_never_panics() {
        let ch = build_client_hello_fixture("ws.example.com", true, 600);
        for cut in 0..=300 {
            let _ = parse_tls_client_hello(&ch[..cut]);
            let _ = parse_tls_client_hello_streaming(&ch[..cut]);
        }
        let garbage: Vec<u8> = (0..=300).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        for cut in 0..=300 {
            let _ = parse_tls_client_hello(&garbage[..cut]);
            let _ = parse_tls_client_hello_streaming(&garbage[..cut]);
        }
    }

    #[test]
    fn test_sni_domain_routing_priority() {
        let bypass = vec![
            "ws.example.com".to_string(),
            "*.internal.example.com".to_string(),
        ];
        let desync = vec!["example.com".to_string(), "*.tg.example.com".to_string()];

        assert!(should_desync_sni(Some("EXAMPLE.COM"), &bypass, &desync));
        assert!(should_desync_sni(
            Some("dc2.tg.example.com"),
            &bypass,
            &desync
        ));
        assert!(!should_desync_sni(Some("ws.example.com"), &bypass, &desync));
        assert!(!should_desync_sni(
            Some("api.internal.example.com"),
            &bypass,
            &desync
        ));
        assert!(!should_desync_sni(
            Some("www.example.com"),
            &bypass,
            &desync
        ));
        assert!(!should_desync_sni(None, &bypass, &desync));

        let catch_all = vec!["*".to_string()];
        assert!(!should_desync_sni(
            Some("ws.example.com"),
            &bypass,
            &catch_all
        ));
        assert!(should_desync_sni(
            Some("any-other.org"),
            &bypass,
            &catch_all
        ));
    }
}
