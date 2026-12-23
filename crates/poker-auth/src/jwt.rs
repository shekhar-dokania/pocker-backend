//! Pure-Rust HS256 JWT signing/verification, `AuthClaims`, and rotating refresh token pairs.

use std::fmt;

use crate::crypto::{base64url_decode, base64url_encode, constant_time_eq, hmac_sha256};
use crate::types::{AuthError, Clock, Timestamp, UserId};

/// Authorization scopes embedded in `AuthClaims`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthScope {
    /// Basic authenticated account access (profile, age confirmation, grievance).
    Account,
    /// Access to Club lobbies and social features (still requires 18+ for club join).
    Lobby,
    /// Full gameplay scope (Club Join / Table Seat); granted ONLY after 18+ age verification.
    Gameplay,
}

impl AuthScope {
    /// Returns the wire string representation of this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Lobby => "lobby",
            Self::Gameplay => "gameplay",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "account" => Some(Self::Account),
            "lobby" => Some(Self::Lobby),
            "gameplay" => Some(Self::Gameplay),
            _ => None,
        }
    }
}

impl fmt::Display for AuthScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verified JWT access token claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthClaims {
    /// Authenticated user ID (`sub` claim).
    pub sub: UserId,
    /// Token issuer (`iss` claim).
    pub iss: String,
    /// Issued-at Unix timestamp (`iat` claim).
    pub iat: Timestamp,
    /// Expiration Unix timestamp (`exp` claim).
    pub exp: Timestamp,
    /// Unique JWT ID (`jti` claim).
    pub jti: String,
    /// Server-side session identifier bound to rotating refresh tokens.
    pub session_id: String,
    /// Whether the user has completed mandatory 18+ age verification.
    pub age_verified_18_plus: bool,
    /// Granted authorization scopes.
    pub scopes: Vec<AuthScope>,
}

impl AuthClaims {
    /// Builds claims for an authenticated user, granting `Gameplay` scope only if `age_verified_18_plus` is `true`.
    #[must_use]
    pub fn for_user(
        user_id: UserId,
        issuer: impl Into<String>,
        iat: Timestamp,
        ttl_secs: u64,
        jti: impl Into<String>,
        session_id: impl Into<String>,
        age_verified_18_plus: bool,
    ) -> Self {
        let mut scopes = vec![AuthScope::Account, AuthScope::Lobby];
        if age_verified_18_plus {
            scopes.push(AuthScope::Gameplay);
        }
        Self {
            sub: user_id,
            iss: issuer.into(),
            iat,
            exp: iat.saturating_add_secs(ttl_secs),
            jti: jti.into(),
            session_id: session_id.into(),
            age_verified_18_plus,
            scopes,
        }
    }

    /// Returns `true` if the claims carry `AuthScope::Gameplay` and `age_verified_18_plus == true`.
    #[must_use]
    pub fn has_gameplay_scope(&self) -> bool {
        self.age_verified_18_plus && self.scopes.contains(&AuthScope::Gameplay)
    }
}

/// Configuration for JWT signing and session token lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtConfig {
    /// HMAC-SHA256 signing secret (should be at least 32 bytes in production).
    pub secret: Vec<u8>,
    /// Expected `iss` claim value.
    pub issuer: String,
    /// Access token time-to-live in seconds (default: 900s = 15 minutes).
    pub access_ttl_secs: u64,
    /// Refresh token time-to-live in seconds (default: 30 days).
    pub refresh_ttl_secs: u64,
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            secret: b"poker-auth-dev-secret-change-in-production-32b".to_vec(),
            issuer: "poker-auth".to_owned(),
            access_ttl_secs: 3600,
            refresh_ttl_secs: 30 * 24 * 3600,
        }
    }
}

/// Issued access + rotating refresh token pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPair {
    /// Short-lived HS256 JWT access token.
    pub access_token: String,
    /// Expiration timestamp of `access_token`.
    pub expires_at: Timestamp,
    /// Opaque rotating refresh token.
    pub refresh_token: String,
    /// Expiration timestamp of `refresh_token`.
    pub refresh_expires_at: Timestamp,
    /// Session identifier associated with this token family.
    pub session_id: String,
}

/// Signs `claims` into an HS256 JWT compact serialization (`header.payload.signature`).
pub fn sign_jwt(claims: &AuthClaims, secret: &[u8]) -> Result<String, AuthError> {
    if secret.is_empty() {
        return Err(AuthError::InvalidToken("empty signing secret".to_owned()));
    }
    if claims.scopes.contains(&AuthScope::Gameplay) && !claims.age_verified_18_plus {
        return Err(AuthError::AgeVerificationRequired);
    }

    let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
    let payload_json = encode_claims_json(claims);

    let header_b64 = base64url_encode(header_json.as_bytes());
    let payload_b64 = base64url_encode(payload_json.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = base64url_encode(&sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies an HS256 JWT token against `secret`, `expected_issuer`, and `clock`.
pub fn verify_jwt(
    token: &str,
    secret: &[u8],
    expected_issuer: &str,
    clock: &dyn Clock,
) -> Result<AuthClaims, AuthError> {
    if token.trim().is_empty() {
        return Err(AuthError::Unauthenticated("missing bearer token".to_owned()));
    }
    if secret.is_empty() {
        return Err(AuthError::InvalidToken("empty verification secret".to_owned()));
    }

    let mut parts = token.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing JWT header".to_owned()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing JWT payload".to_owned()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing JWT signature".to_owned()))?;
    if parts.next().is_some() {
        return Err(AuthError::InvalidToken("unexpected extra JWT segment".to_owned()));
    }

    // SEC-05: Bound encoded lengths and verify HMAC-SHA256 signature BEFORE decoding
    // or parsing untrusted header/payload JSON.
    let max_header_b64 = (MAX_JWT_HEADER_BYTES * 4).div_ceil(3);
    let max_payload_b64 = (MAX_JWT_PAYLOAD_BYTES * 4).div_ceil(3);
    if header_b64.len() > max_header_b64 {
        return Err(AuthError::InvalidToken("JWT header exceeds size limit".to_owned()));
    }
    if payload_b64.len() > max_payload_b64 {
        return Err(AuthError::InvalidToken("JWT payload exceeds size limit".to_owned()));
    }
    if sig_b64.len() > MAX_JWT_SIG_B64_LEN {
        return Err(AuthError::InvalidToken("JWT signature exceeds size limit".to_owned()));
    }

    let provided_sig = base64url_decode(sig_b64)
        .map_err(|e| AuthError::InvalidToken(format!("signature base64url: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
    if !constant_time_eq(&provided_sig, &expected_sig) {
        return Err(AuthError::InvalidToken("signature mismatch".to_owned()));
    }

    let header_bytes = base64url_decode(header_b64)
        .map_err(|e| AuthError::InvalidToken(format!("header base64url: {e}")))?;
    if header_bytes.len() > MAX_JWT_HEADER_BYTES {
        return Err(AuthError::InvalidToken("JWT header exceeds decoded size limit".to_owned()));
    }
    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|_| AuthError::InvalidToken("header is not UTF-8".to_owned()))?;
    verify_header_json(header_str)?;

    let payload_bytes = base64url_decode(payload_b64)
        .map_err(|e| AuthError::InvalidToken(format!("payload base64url: {e}")))?;
    if payload_bytes.len() > MAX_JWT_PAYLOAD_BYTES {
        return Err(AuthError::InvalidToken("JWT payload exceeds decoded size limit".to_owned()));
    }
    let payload_str = std::str::from_utf8(&payload_bytes)
        .map_err(|_| AuthError::InvalidToken("payload is not UTF-8".to_owned()))?;
    let claims = decode_claims_json(payload_str)?;

    if claims.sub.as_u64() == 0 {
        return Err(AuthError::Unauthenticated(
            "zero user id not permitted".to_owned(),
        ));
    }
    if claims.iss != expected_issuer {
        return Err(AuthError::InvalidToken("issuer mismatch".to_owned()));
    }
    if claims.scopes.contains(&AuthScope::Gameplay) && !claims.age_verified_18_plus {
        return Err(AuthError::InvalidToken(
            "gameplay scope without 18+ verification".to_owned(),
        ));
    }
    if clock.now() >= claims.exp {
        return Err(AuthError::TokenExpired);
    }

    Ok(claims)
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode_claims_json(claims: &AuthClaims) -> String {
    let mut out = String::with_capacity(192);
    out.push('{');
    out.push_str(r#""sub":"#);
    push_json_escaped(&mut out, &claims.sub.0.to_string());
    out.push_str(r#","iss":"#);
    push_json_escaped(&mut out, &claims.iss);
    out.push_str(r#","iat":"#);
    out.push_str(&claims.iat.0.to_string());
    out.push_str(r#","exp":"#);
    out.push_str(&claims.exp.0.to_string());
    out.push_str(r#","jti":"#);
    push_json_escaped(&mut out, &claims.jti);
    out.push_str(r#","sid":"#);
    push_json_escaped(&mut out, &claims.session_id);
    out.push_str(r#","age_18":"#);
    out.push_str(if claims.age_verified_18_plus { "true" } else { "false" });
    out.push_str(r#","scopes":["#);
    for (idx, scope) in claims.scopes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, scope.as_str());
    }
    out.push_str("]}");
    out
}

fn verify_header_json(json: &str) -> Result<(), AuthError> {
    let mut parser = JsonParser::new(json);
    let mut alg: Option<String> = None;
    let mut typ: Option<String> = None;
    parser.parse_object(|key, p| match key.as_str() {
        "alg" => {
            alg = Some(p.parse_string()?);
            Ok(())
        }
        "typ" => {
            typ = Some(p.parse_string()?);
            Ok(())
        }
        _ => p.skip_value(),
    })?;

    match alg.as_deref() {
        Some("HS256") => {}
        Some(other) => {
            return Err(AuthError::InvalidToken(format!(
                "unsupported alg '{other}'"
            )));
        }
        None => return Err(AuthError::InvalidToken("missing alg header".to_owned())),
    }
    if let Some(t) = typ.as_deref() {
        if !t.eq_ignore_ascii_case("JWT") {
            return Err(AuthError::InvalidToken(format!("unexpected typ '{t}'")));
        }
    }
    Ok(())
}

fn decode_claims_json(json: &str) -> Result<AuthClaims, AuthError> {
    let mut parser = JsonParser::new(json);
    let mut sub: Option<UserId> = None;
    let mut iss: Option<String> = None;
    let mut iat: Option<Timestamp> = None;
    let mut exp: Option<Timestamp> = None;
    let mut jti: Option<String> = None;
    let mut sid: Option<String> = None;
    let mut age_18: Option<bool> = None;
    let mut scopes: Option<Vec<AuthScope>> = None;

    parser.parse_object(|key, p| match key.as_str() {
        "sub" => {
            let s = p.parse_string()?;
            let id = s
                .parse::<u64>()
                .map_err(|_| AuthError::InvalidToken("invalid sub claim".to_owned()))?;
            sub = Some(UserId(id));
            Ok(())
        }
        "iss" => {
            iss = Some(p.parse_string()?);
            Ok(())
        }
        "iat" => {
            iat = Some(Timestamp(p.parse_u64()?));
            Ok(())
        }
        "exp" => {
            exp = Some(Timestamp(p.parse_u64()?));
            Ok(())
        }
        "jti" => {
            jti = Some(p.parse_string()?);
            Ok(())
        }
        "sid" => {
            sid = Some(p.parse_string()?);
            Ok(())
        }
        "age_18" => {
            age_18 = Some(p.parse_bool()?);
            Ok(())
        }
        "scopes" => {
            let arr = p.parse_string_array()?;
            let mut parsed = Vec::with_capacity(arr.len());
            for item in arr {
                let scope = AuthScope::parse(&item).ok_or_else(|| {
                    AuthError::InvalidToken(format!("unknown scope '{item}'"))
                })?;
                parsed.push(scope);
            }
            scopes = Some(parsed);
            Ok(())
        }
        _ => p.skip_value(),
    })?;

    Ok(AuthClaims {
        sub: sub.ok_or_else(|| AuthError::InvalidToken("missing sub claim".to_owned()))?,
        iss: iss.ok_or_else(|| AuthError::InvalidToken("missing iss claim".to_owned()))?,
        iat: iat.ok_or_else(|| AuthError::InvalidToken("missing iat claim".to_owned()))?,
        exp: exp.ok_or_else(|| AuthError::InvalidToken("missing exp claim".to_owned()))?,
        jti: jti.ok_or_else(|| AuthError::InvalidToken("missing jti claim".to_owned()))?,
        session_id: sid
            .ok_or_else(|| AuthError::InvalidToken("missing sid claim".to_owned()))?,
        age_verified_18_plus: age_18
            .ok_or_else(|| AuthError::InvalidToken("missing age_18 claim".to_owned()))?,
        scopes: scopes
            .ok_or_else(|| AuthError::InvalidToken("missing scopes claim".to_owned()))?,
    })
}

/// Minimal strict JSON parser for JWT headers and claims.
const MAX_JWT_HEADER_BYTES: usize = 512;
const MAX_JWT_PAYLOAD_BYTES: usize = 8192;
const MAX_JWT_SIG_B64_LEN: usize = 64;
const MAX_JSON_DEPTH: usize = 16;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn enter_container(&mut self) -> Result<(), AuthError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn err(&self, msg: &str) -> AuthError {
        AuthError::InvalidToken(format!("malformed JWT JSON: {msg}"))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), AuthError> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err("unexpected token")),
        }
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), AuthError>
    where
        F: FnMut(String, &mut JsonParser<'a>) -> Result<(), AuthError>,
    {
        self.enter_container()?;
        self.expect(b'{')?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave_container();
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err(self.err("trailing data"));
            }
            return Ok(());
        }

        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            on_field(key, self)?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_container();
                    break;
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing data"));
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, AuthError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(code as u32)
                            .ok_or_else(|| self.err("invalid unicode escape"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("invalid escape sequence")),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid utf-8"))?;
                let ch = s.chars().next().ok_or_else(|| self.err("eof"))?;
                if (ch as u32) < 0x20 {
                    return Err(self.err("unescaped control character"));
                }
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, AuthError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated unicode escape"));
        }
        let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex"))?;
        let val = u16::from_str_radix(hex_str, 16)
            .map_err(|_| self.err("invalid unicode hex digits"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_u64(&mut self) -> Result<u64, AuthError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(self.err("expected unsigned integer"));
        }
        let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number"))?;
        num_str
            .parse::<u64>()
            .map_err(|_| self.err("integer overflow"))
    }

    fn parse_bool(&mut self) -> Result<bool, AuthError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean"))
        }
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, AuthError> {
        self.enter_container()?;
        self.expect(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_container();
            return Ok(items);
        }
        loop {
            items.push(self.parse_string()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(items);
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn skip_value(&mut self) -> Result<(), AuthError> {
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b't' | b'f') => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(())
                } else {
                    Err(self.err("expected null"))
                }
            }
            Some(b'0'..=b'9') => {
                let _ = self.parse_u64()?;
                Ok(())
            }
            Some(b'{') => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.leave_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
            }
            Some(b'[') => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.leave_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
            }
            _ => Err(self.err("unexpected JSON value")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MockClock;

    #[test]
    fn jwt_sign_and_verify_round_trip() {
        let clock = MockClock::new(1_000);
        let secret = b"super-secret-jwt-key-32-bytes-ok";
        let claims = AuthClaims::for_user(
            UserId(42),
            "poker-auth",
            clock.now(),
            900,
            "jti-1",
            "sess-1",
            true,
        );
        let token = sign_jwt(&claims, secret).expect("sign");
        let verified = verify_jwt(&token, secret, "poker-auth", &clock).expect("verify");
        assert_eq!(verified, claims);
        assert!(verified.has_gameplay_scope());
    }

    #[test]
    fn jwt_rejects_tampered_alg_none_and_expired() {
        let clock = MockClock::new(1_000);
        let secret = b"super-secret-jwt-key-32-bytes-ok";
        let claims = AuthClaims::for_user(
            UserId(7),
            "poker-auth",
            clock.now(),
            60,
            "jti-2",
            "sess-2",
            false,
        );
        assert!(!claims.has_gameplay_scope());
        let token = sign_jwt(&claims, secret).expect("sign");

        // Wrong secret
        assert!(matches!(
            verify_jwt(&token, b"wrong-secret", "poker-auth", &clock),
            Err(AuthError::InvalidToken(_))
        ));

        // alg=none downgrade attempt
        let parts: Vec<&str> = token.split('.').collect();
        let none_header = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let forged = format!("{none_header}.{}.{}", parts[1], parts[2]);
        assert!(matches!(
            verify_jwt(&forged, secret, "poker-auth", &clock),
            Err(AuthError::InvalidToken(_))
        ));

        // Expired
        clock.advance(60);
        assert_eq!(
            verify_jwt(&token, secret, "poker-auth", &clock),
            Err(AuthError::TokenExpired)
        );
    }

    #[test]
    fn jwt_rejects_gameplay_scope_without_18_plus() {
        let secret = b"secret";
        let bad_claims = AuthClaims {
            sub: UserId(1),
            iss: "poker-auth".to_owned(),
            iat: Timestamp(1_000),
            exp: Timestamp(1_900),
            jti: "jti".to_owned(),
            session_id: "sess".to_owned(),
            age_verified_18_plus: false,
            scopes: vec![AuthScope::Account, AuthScope::Gameplay],
        };
        assert_eq!(
            sign_jwt(&bad_claims, secret),
            Err(AuthError::AgeVerificationRequired)
        );
    }

    #[test]
    fn jwt_rejects_deeply_nested_untrusted_header_without_stack_overflow() {
        let clock = MockClock::new(1_000);
        let secret = b"super-secret-jwt-key-32-bytes-ok";

        // 1. 10,000 nested '[' in untrusted unsigned JWT header (SEC-05 DoS exploit payload)
        let deep = format!(r#"{{"alg":"HS256","x":{}{}}}"#, "[".repeat(10_000), "]".repeat(10_000));
        let header_b64 = base64url_encode(deep.as_bytes());
        let payload_b64 = base64url_encode(br#"{"sub":"1"}"#);
        let fake_sig = base64url_encode(&[0u8; 32]);
        let forged = format!("{header_b64}.{payload_b64}.{fake_sig}");
        assert!(matches!(
            verify_jwt(&forged, secret, "poker-auth", &clock),
            Err(AuthError::InvalidToken(_))
        ));

        // 2. Even a validly signed header with nesting > MAX_JSON_DEPTH is rejected safely.
        let nested_signed = format!(r#"{{"alg":"HS256","x":{}{}}}"#, "[".repeat(32), "]".repeat(32));
        let nested_hdr_b64 = base64url_encode(nested_signed.as_bytes());
        let sig_input = format!("{nested_hdr_b64}.{payload_b64}");
        let sig = base64url_encode(&hmac_sha256(secret, sig_input.as_bytes()));
        let signed_nested = format!("{sig_input}.{sig}");
        assert!(matches!(
            verify_jwt(&signed_nested, secret, "poker-auth", &clock),
            Err(AuthError::InvalidToken(_))
        ));
    }
}
