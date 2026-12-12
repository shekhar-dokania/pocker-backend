//! Pluggable SMS (`+91` DLT) and OIDC (Google/Apple) provider ports and deterministic test mocks.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::account::{is_india_phone, AppleRevocationEvent, DltConfig};
use crate::types::{AuthError, BoxFuture, Clock, SystemClock, Timestamp};

/// Receipt returned by an SMS provider upon accepting an OTP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsDeliveryReceipt {
    /// Provider-assigned message identifier.
    pub provider_message_id: String,
    /// Rendered message body delivered (or queued).
    pub rendered_body: String,
    /// Timestamp when the provider accepted the message.
    pub accepted_at: Timestamp,
}

/// Pluggable SMS delivery port supporting Indian DLT metadata.
pub trait SmsProviderPort: Send + Sync {
    /// Sends an OTP code to `e164`. Indian `+91` numbers require a valid `DltConfig`.
    fn send_otp<'a>(
        &'a self,
        e164: &'a str,
        code: &'a str,
        dlt: Option<&'a DltConfig>,
    ) -> BoxFuture<'a, Result<SmsDeliveryReceipt, AuthError>>;
}

/// Record of an SMS captured by [`MockSmsProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentSms {
    /// Destination E.164 phone number.
    pub to_e164: String,
    /// OTP code sent.
    pub code: String,
    /// Rendered DLT/plain message text.
    pub body: String,
    /// DLT configuration attached to the message, if any.
    pub dlt_config: Option<DltConfig>,
    /// Timestamp when sent.
    pub sent_at: Timestamp,
}

#[derive(Default)]
struct MockSmsState {
    sent: Vec<SentSms>,
    next_id: u64,
    fail_next: Option<String>,
}

/// In-memory mock implementation of [`SmsProviderPort`] for headless integration tests.
pub struct MockSmsProvider {
    state: Mutex<MockSmsState>,
    clock: Box<dyn Clock>,
}

impl Default for MockSmsProvider {
    fn default() -> Self {
        Self::new(Box::new(SystemClock))
    }
}

impl MockSmsProvider {
    /// Creates a new [`MockSmsProvider`] using the provided clock.
    #[must_use]
    pub fn new(clock: Box<dyn Clock>) -> Self {
        Self {
            state: Mutex::new(MockSmsState::default()),
            clock,
        }
    }

    /// Configures the next `send_otp` call to fail with `reason`.
    pub fn fail_next_with(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next = Some(reason.into());
        }
    }

    /// Returns a snapshot of all SMS messages sent through this mock.
    #[must_use]
    pub fn sent_messages(&self) -> Vec<SentSms> {
        self.state
            .lock()
            .map(|g| g.sent.clone())
            .unwrap_or_default()
    }

    /// Returns the most recent OTP code sent to `e164`, if any.
    #[must_use]
    pub fn last_otp_for(&self, e164: &str) -> Option<String> {
        self.state.lock().ok().and_then(|g| {
            g.sent
                .iter()
                .rev()
                .find(|m| m.to_e164 == e164)
                .map(|m| m.code.clone())
        })
    }
}

impl SmsProviderPort for MockSmsProvider {
    fn send_otp<'a>(
        &'a self,
        e164: &'a str,
        code: &'a str,
        dlt: Option<&'a DltConfig>,
    ) -> BoxFuture<'a, Result<SmsDeliveryReceipt, AuthError>> {
        Box::pin(async move {
            if is_india_phone(e164) {
                let cfg = dlt.ok_or_else(|| {
                    AuthError::DltConfigurationMissing(
                        "Indian +91 SMS requires DltConfig".to_owned(),
                    )
                })?;
                cfg.validate()?;
            } else if let Some(cfg) = dlt {
                cfg.validate()?;
            }

            let mut guard = self
                .state
                .lock()
                .map_err(|_| AuthError::SmsDeliveryFailed("sms mock lock poisoned".to_owned()))?;

            if let Some(reason) = guard.fail_next.take() {
                return Err(AuthError::SmsDeliveryFailed(reason));
            }

            guard.next_id += 1;
            let msg_id = format!("mock-sms-{}", guard.next_id);
            let now = self.clock.now();
            let body = match dlt {
                Some(cfg) => cfg.render_otp_message(code),
                None => format!("Your Club Poker verification code is {code}."),
            };

            guard.sent.push(SentSms {
                to_e164: e164.to_owned(),
                code: code.to_owned(),
                body: body.clone(),
                dlt_config: dlt.cloned(),
                sent_at: now,
            });

            Ok(SmsDeliveryReceipt {
                provider_message_id: msg_id,
                rendered_body: body,
                accepted_at: now,
            })
        })
    }
}

/// Supported external OIDC / social identity providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OidcProvider {
    /// Google Sign-In.
    Google,
    /// Apple Sign-In.
    Apple,
    /// Facebook Login.
    Facebook,
}

impl OidcProvider {
    /// Lowercase wire identifier for this provider (`"google"`, `"apple"`, `"facebook"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Apple => "apple",
            Self::Facebook => "facebook",
        }
    }
}

/// Verified identity claims returned by [`OidcVerifierPort`] and [`SocialAuthVerifierPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClaims {
    /// Provider that issued the identity token.
    pub provider: OidcProvider,
    /// Stable unique `sub` identifier for the user at `provider`.
    pub subject: String,
    /// Optional email address from the ID token.
    pub email: Option<String>,
    /// Whether the email is verified by the provider.
    pub email_verified: bool,
    /// Optional display name from the ID token.
    pub display_name: Option<String>,
    /// True if Apple Hide My Email private relay address is used.
    pub is_private_relay: bool,
}

/// Pluggable OIDC ID-token verification port for Google, Apple, and Facebook Sign-In.
pub trait OidcVerifierPort: Send + Sync {
    /// Verifies `id_token` issued by `provider` and returns normalized [`OidcClaims`].
    fn verify_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>>;
}

/// Parameters for exchanging an OAuth2/PKCE authorization code with an upstream social provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthCodeExchangeRequest<'a> {
    /// Authorization code returned by the provider's OAuth2 redirect.
    pub code: &'a str,
    /// Optional PKCE `code_verifier` matching the authorization request's `code_challenge`.
    pub code_verifier: Option<&'a str>,
    /// Optional redirect URI used during authorization.
    pub redirect_uri: Option<&'a str>,
    /// Optional OAuth `client_id` used to mint the authorization code.
    pub client_id: Option<&'a str>,
    /// Optional raw nonce expected in the returned ID token.
    pub nonce: Option<&'a str>,
}

/// Production social authentication verifier port supporting JWKS OIDC ID tokens,
/// OAuth2/PKCE authorization code exchange, Facebook Graph token validation, and
/// Apple Server-to-Server revocation JWS verification.
pub trait SocialAuthVerifierPort: Send + Sync {
    /// Verifies an OIDC ID token issued by `provider` with an optional raw `nonce` check.
    fn verify_oidc_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
        nonce: Option<&'a str>,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>>;

    /// Exchanges an OAuth2 authorization code at `provider` and returns verified [`OidcClaims`].
    fn exchange_oauth_code<'a>(
        &'a self,
        provider: OidcProvider,
        request: OAuthCodeExchangeRequest<'a>,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>>;

    /// Verifies a Facebook Graph API user access token (`debug_token` + `/me`).
    fn verify_facebook_access_token<'a>(
        &'a self,
        access_token: &'a str,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>>;

    /// Cryptographically verifies an Apple Sign-In Server-to-Server notification JWS payload.
    fn verify_apple_revocation_jws<'a>(
        &'a self,
        payload: &'a str,
    ) -> BoxFuture<'a, Result<AppleRevocationEvent, AuthError>>;
}

/// Deterministic in-memory mock implementation of [`OidcVerifierPort`] and [`SocialAuthVerifierPort`].
#[derive(Default)]
pub struct MockOidcVerifier {
    tokens: Mutex<HashMap<(OidcProvider, String), Result<OidcClaims, AuthError>>>,
    codes: Mutex<HashMap<(OidcProvider, String), Result<OidcClaims, AuthError>>>,
    facebook_access_tokens: Mutex<HashMap<String, Result<OidcClaims, AuthError>>>,
    apple_revocations: Mutex<HashMap<String, Result<AppleRevocationEvent, AuthError>>>,
}

impl MockOidcVerifier {
    /// Creates an empty [`MockOidcVerifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a valid mock ID token that resolves to `claims`.
    pub fn register_token(&self, id_token: impl Into<String>, claims: OidcClaims) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.insert((claims.provider, id_token.into()), Ok(claims));
        }
    }

    /// Registers a token that explicitly fails verification with `error`.
    pub fn register_error(
        &self,
        provider: OidcProvider,
        id_token: impl Into<String>,
        error: AuthError,
    ) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.insert((provider, id_token.into()), Err(error));
        }
    }

    /// Registers a mock OAuth2 authorization code that resolves to `claims`.
    pub fn register_oauth_code(&self, code: impl Into<String>, claims: OidcClaims) {
        if let Ok(mut guard) = self.codes.lock() {
            guard.insert((claims.provider, code.into()), Ok(claims));
        }
    }

    /// Registers a mock Facebook Graph access token that resolves to `claims`.
    pub fn register_facebook_access_token(
        &self,
        access_token: impl Into<String>,
        claims: OidcClaims,
    ) {
        if let Ok(mut guard) = self.facebook_access_tokens.lock() {
            guard.insert(access_token.into(), Ok(claims));
        }
    }

    /// Registers a mock Apple S2S revocation JWS payload that resolves to `event`.
    pub fn register_apple_revocation_payload(
        &self,
        payload: impl Into<String>,
        event: AppleRevocationEvent,
    ) {
        if let Ok(mut guard) = self.apple_revocations.lock() {
            guard.insert(payload.into(), Ok(event));
        }
    }
}

impl OidcVerifierPort for MockOidcVerifier {
    fn verify_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            if id_token.trim().is_empty() {
                return Err(AuthError::InvalidOidcToken("empty ID token".to_owned()));
            }
            let guard = self
                .tokens
                .lock()
                .map_err(|_| AuthError::InvalidOidcToken("verifier lock poisoned".to_owned()))?;
            match guard.get(&(provider, id_token.to_owned())) {
                Some(res) => res.clone(),
                None => Err(AuthError::InvalidOidcToken(
                    "unrecognized or expired OIDC token".to_owned(),
                )),
            }
        })
    }
}

impl SocialAuthVerifierPort for MockOidcVerifier {
    fn verify_oidc_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
        _nonce: Option<&'a str>,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>> {
        self.verify_id_token(provider, id_token)
    }

    fn exchange_oauth_code<'a>(
        &'a self,
        provider: OidcProvider,
        request: OAuthCodeExchangeRequest<'a>,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            if request.code.trim().is_empty() {
                return Err(AuthError::InvalidOidcToken("empty authorization code".to_owned()));
            }
            let guard = self
                .codes
                .lock()
                .map_err(|_| AuthError::InvalidOidcToken("verifier lock poisoned".to_owned()))?;
            match guard.get(&(provider, request.code.to_owned())) {
                Some(res) => res.clone(),
                None => Err(AuthError::InvalidOidcToken(
                    "unrecognized OAuth authorization code".to_owned(),
                )),
            }
        })
    }

    fn verify_facebook_access_token<'a>(
        &'a self,
        access_token: &'a str,
    ) -> BoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            if access_token.trim().is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty Facebook access token".to_owned(),
                ));
            }
            let guard = self
                .facebook_access_tokens
                .lock()
                .map_err(|_| AuthError::InvalidOidcToken("verifier lock poisoned".to_owned()))?;
            match guard.get(access_token) {
                Some(res) => res.clone(),
                None => Err(AuthError::InvalidOidcToken(
                    "unrecognized Facebook access token".to_owned(),
                )),
            }
        })
    }

    fn verify_apple_revocation_jws<'a>(
        &'a self,
        payload: &'a str,
    ) -> BoxFuture<'a, Result<AppleRevocationEvent, AuthError>> {
        Box::pin(async move {
            if payload.trim().is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty Apple revocation payload".to_owned(),
                ));
            }
            let guard = self
                .apple_revocations
                .lock()
                .map_err(|_| AuthError::InvalidOidcToken("verifier lock poisoned".to_owned()))?;
            match guard.get(payload) {
                Some(res) => res.clone(),
                None => Err(AuthError::InvalidOidcToken(
                    "unrecognized Apple revocation payload".to_owned(),
                )),
            }
        })
    }
}
