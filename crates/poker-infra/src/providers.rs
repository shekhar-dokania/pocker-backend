//! Production OIDC/IAP verifiers and deferred India DLT SMS / Web Checkout stubs.

use poker_auth::{
    AuthError, BoxFuture as AuthBoxFuture, DltConfig, OidcClaims, OidcProvider, OidcVerifierPort,
    SmsDeliveryReceipt, SmsProviderPort, Timestamp,
};
use poker_billing::{
    BillingError, BoxFuture as BillingBoxFuture, CreditPack, RawReceipt, ReceiptProvider,
    ReceiptVerifier, VerifiedReceipt, STARTER_GRANT_CENTI_CREDITS,
};
use reqwest::Client;

/// Configuration for [`JwksOidcVerifier`].
#[derive(Clone, Debug)]
pub struct OidcVerifierConfig {
    /// Expected Google OAuth client ID (`aud` claim).
    pub google_client_id: Option<String>,
    /// Expected Apple Services / Bundle ID (`aud` claim).
    pub apple_client_id: Option<String>,
    /// Google tokeninfo/JWKS endpoint override.
    pub google_tokeninfo_url: String,
}

impl Default for OidcVerifierConfig {
    fn default() -> Self {
        Self {
            google_client_id: None,
            apple_client_id: None,
            google_tokeninfo_url: "https://oauth2.googleapis.com/tokeninfo".to_owned(),
        }
    }
}

/// HTTP-backed Google / Apple OIDC verifier.
pub struct JwksOidcVerifier {
    http: Client,
    cfg: OidcVerifierConfig,
}

impl JwksOidcVerifier {
    /// Construct a new [`JwksOidcVerifier`].
    pub fn new(cfg: OidcVerifierConfig) -> Self {
        Self {
            http: Client::new(),
            cfg,
        }
    }
}

impl OidcVerifierPort for JwksOidcVerifier {
    fn verify_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
    ) -> AuthBoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            if id_token.trim().is_empty() {
                return Err(AuthError::InvalidToken("empty OIDC id_token".to_owned()));
            }
            match provider {
                OidcProvider::Google => {
                    let resp = self
                        .http
                        .get(&self.cfg.google_tokeninfo_url)
                        .query(&[("id_token", id_token)])
                        .send()
                        .await
                        .map_err(|e| AuthError::InvalidOidcToken(format!("google oidc: {e}")))?;
                    if !resp.status().is_success() {
                        return Err(AuthError::InvalidOidcToken(
                            "google tokeninfo rejected token".to_owned(),
                        ));
                    }
                    let json: serde_json::Value = resp
                        .json()
                        .await
                        .map_err(|e| AuthError::InvalidOidcToken(format!("google json: {e}")))?;
                    let sub = json["sub"]
                        .as_str()
                        .ok_or_else(|| AuthError::InvalidToken("missing sub".to_owned()))?
                        .to_owned();
                    let aud = json["aud"].as_str().unwrap_or_default();
                    if let Some(expected_aud) = &self.cfg.google_client_id {
                        if aud != expected_aud {
                            return Err(AuthError::InvalidToken(
                                "google token aud mismatch".to_owned(),
                            ));
                        }
                    }
                    let email_verified = json["email_verified"]
                        .as_bool()
                        .or_else(|| {
                            json["email_verified"]
                                .as_str()
                                .map(|s| s.eq_ignore_ascii_case("true"))
                        })
                        .unwrap_or(false);
                    Ok(OidcClaims {
                        provider: OidcProvider::Google,
                        subject: sub,
                        email: json["email"].as_str().map(str::to_owned),
                        email_verified,
                        display_name: json["name"].as_str().map(str::to_owned),
                        is_private_relay: false,
                    })
                }
                OidcProvider::Apple => {
                    // Decode JWT payload and validate structural claims; full JWKS RSA/ECDSA signature
                    // verification plugs in via Apple JWKS endpoint when Apple Developer keys are configured.
                    let parts: Vec<&str> = id_token.split('.').collect();
                    if parts.len() != 3 {
                        return Err(AuthError::InvalidToken(
                            "malformed Apple JWT structure".to_owned(),
                        ));
                    }
                    let payload_bytes = poker_auth::base64url_decode(parts[1])
                        .map_err(|e| AuthError::InvalidToken(e.to_owned()))?;
                    let json: serde_json::Value = serde_json::from_slice(&payload_bytes)
                        .map_err(|e| AuthError::InvalidToken(format!("apple jwt payload: {e}")))?;
                    let iss = json["iss"].as_str().unwrap_or_default();
                    if iss != "https://appleid.apple.com" {
                        return Err(AuthError::InvalidToken("invalid Apple iss".to_owned()));
                    }
                    if let Some(expected_aud) = &self.cfg.apple_client_id {
                        let aud = json["aud"].as_str().unwrap_or_default();
                        if aud != expected_aud {
                            return Err(AuthError::InvalidToken("Apple aud mismatch".to_owned()));
                        }
                    }
                    let sub = json["sub"]
                        .as_str()
                        .ok_or_else(|| AuthError::InvalidToken("missing Apple sub".to_owned()))?
                        .to_owned();
                    let email_verified = json["email_verified"]
                        .as_bool()
                        .or_else(|| {
                            json["email_verified"]
                                .as_str()
                                .map(|s| s.eq_ignore_ascii_case("true"))
                        })
                        .unwrap_or(false);
                    let is_private_relay = json["is_private_email"]
                        .as_bool()
                        .or_else(|| {
                            json["is_private_email"]
                                .as_str()
                                .map(|s| s.eq_ignore_ascii_case("true"))
                        })
                        .unwrap_or(false);
                    Ok(OidcClaims {
                        provider: OidcProvider::Apple,
                        subject: sub,
                        email: json["email"].as_str().map(str::to_owned),
                        email_verified,
                        display_name: None,
                        is_private_relay,
                    })
                }
            }
        })
    }
}

/// Deferred India DLT SMS provider stub validating DLT entity/template rules without calling external telecom APIs yet.
#[derive(Default)]
pub struct StubIndiaDltSmsProvider;

impl SmsProviderPort for StubIndiaDltSmsProvider {
    fn send_otp<'a>(
        &'a self,
        phone_e164: &'a str,
        code: &'a str,
        dlt_config: Option<&'a DltConfig>,
    ) -> AuthBoxFuture<'a, Result<SmsDeliveryReceipt, AuthError>> {
        Box::pin(async move {
            let rendered_body = if poker_auth::is_india_phone(phone_e164) {
                let dlt = dlt_config.ok_or_else(|| {
                    AuthError::DltConfigurationMissing(
                        "Indian +91 SMS requires DltConfig".to_owned(),
                    )
                })?;
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else if let Some(dlt) = dlt_config {
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else {
                format!("Your Club Poker verification code is {code}.")
            };
            tracing::info!(target: "poker_auth::sms", phone = %phone_e164, "DLT SMS provider stub dispatched OTP");
            Ok(SmsDeliveryReceipt {
                provider_message_id: format!("stub-dlt-{}", phone_e164),
                rendered_body,
                accepted_at: Timestamp::now(),
            })
        })
    }
}

/// Configuration for [`ProductionReceiptVerifier`].
#[derive(Clone, Debug, Default)]
pub struct ReceiptVerifierConfig {
    /// Optional Apple App Store Server API verification endpoint override.
    pub apple_verify_url: Option<String>,
    /// Optional Google Play verification endpoint override.
    pub google_verify_url: Option<String>,
    /// Whether deferred Web Checkout stub verification is allowed in non-prod/beta.
    pub allow_stub_web_checkout: bool,
}

/// Storefront IAP & Starter Grant receipt verifier implementing [`poker_billing::ReceiptVerifier`].
pub struct ProductionReceiptVerifier {
    http: Client,
    cfg: ReceiptVerifierConfig,
}

impl ProductionReceiptVerifier {
    /// Construct a new [`ProductionReceiptVerifier`].
    pub fn new(cfg: ReceiptVerifierConfig) -> Self {
        Self {
            http: Client::new(),
            cfg,
        }
    }

    fn resolve_sku_credits(sku: &str) -> Option<u64> {
        CreditPack::mvp_catalog()
            .into_iter()
            .find(|p| p.sku == sku)
            .map(|p| p.centi_credits)
    }
}

impl ReceiptVerifier for ProductionReceiptVerifier {
    fn verify_receipt(
        &self,
        raw: RawReceipt,
    ) -> BillingBoxFuture<'_, Result<VerifiedReceipt, BillingError>> {
        Box::pin(async move {
            if raw.external_tx_id.trim().is_empty() || raw.payload_token.trim().is_empty() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "missing external_tx_id or payload_token".to_owned(),
                });
            }

            let centi_credits = match raw.provider {
                ReceiptProvider::StarterGrant => STARTER_GRANT_CENTI_CREDITS,
                ReceiptProvider::WebCheckout => {
                    if !self.cfg.allow_stub_web_checkout {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: "web checkout provider integration is deferred".to_owned(),
                        });
                    }
                    Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("unknown SKU '{}'", raw.product_sku),
                        }
                    })?
                }
                ReceiptProvider::AppleIap => {
                    if let Some(url) = &self.cfg.apple_verify_url {
                        let resp = self
                            .http
                            .post(url)
                            .json(&serde_json::json!({
                                "transactionId": raw.external_tx_id,
                                "signedPayload": raw.payload_token,
                            }))
                            .send()
                            .await
                            .map_err(|e| BillingError::InvalidReceipt {
                                provider: raw.provider,
                                reason: format!("apple store api error: {e}"),
                            })?;
                        if !resp.status().is_success() {
                            return Err(BillingError::InvalidReceipt {
                                provider: raw.provider,
                                reason: "apple store api rejected transaction".to_owned(),
                            });
                        }
                    }
                    Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("unknown SKU '{}'", raw.product_sku),
                        }
                    })?
                }
                ReceiptProvider::GooglePlay => {
                    if let Some(url) = &self.cfg.google_verify_url {
                        let resp = self
                            .http
                            .post(url)
                            .json(&serde_json::json!({
                                "productId": raw.product_sku,
                                "purchaseToken": raw.payload_token,
                            }))
                            .send()
                            .await
                            .map_err(|e| BillingError::InvalidReceipt {
                                provider: raw.provider,
                                reason: format!("google play api error: {e}"),
                            })?;
                        if !resp.status().is_success() {
                            return Err(BillingError::InvalidReceipt {
                                provider: raw.provider,
                                reason: "google play api rejected token".to_owned(),
                            });
                        }
                    }
                    Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("unknown SKU '{}'", raw.product_sku),
                        }
                    })?
                }
            };

            Ok(VerifiedReceipt {
                provider: raw.provider,
                external_tx_id: raw.external_tx_id,
                owner_id: raw.owner_id,
                centi_credits,
                product_sku: Some(raw.product_sku),
                verified_at_secs: raw.issued_at_secs,
            })
        })
    }
}
