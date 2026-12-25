//! Integration tests for [`TwilioSmsProvider`] and [`StubIndiaDltSmsProvider`] against an
//! ephemeral local HTTP mock server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine as _;
use poker_auth::{AuthError, DltConfig, SmsProviderPort};
use poker_infra::{StubIndiaDltSmsProvider, TwilioSmsConfig, TwilioSmsProvider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    form: HashMap<String, String>,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form_decode(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((percent_decode(k), percent_decode(v)))
        })
        .collect()
}

async fn spawn_twilio_mock(
    status_line: &'static str,
    response_body: String,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;

            loop {
                let Ok(n) = sock.read(&mut tmp).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if buf.len() >= end + content_length {
                        break;
                    }
                }
            }

            if let Some(end) = header_end {
                let headers_str = String::from_utf8_lossy(&buf[..end]);
                let mut lines = headers_str.lines();
                let req_line = lines.next().unwrap_or_default();
                let mut req_parts = req_line.split_whitespace();
                let method = req_parts.next().unwrap_or_default().to_owned();
                let path = req_parts.next().unwrap_or_default().to_owned();
                let mut authorization = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            authorization = Some(v.trim().to_owned());
                        }
                    }
                }
                let body_str =
                    String::from_utf8_lossy(&buf[end..(end + content_length).min(buf.len())])
                        .to_string();
                captured_bg.lock().unwrap().push(CapturedRequest {
                    method,
                    path,
                    authorization,
                    form: form_decode(&body_str),
                });
            }

            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    (format!("http://{addr}"), captured)
}

#[test]
fn twilio_config_debug_redacts_auth_token() {
    let cfg = TwilioSmsConfig {
        account_sid: "AC1234567890".to_owned(),
        auth_token: "super-secret-twilio-token".to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: None,
        api_base_url: "https://api.twilio.com".to_owned(),
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("AC1234567890"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("super-secret-twilio-token"));
}

#[tokio::test]
async fn twilio_sms_sends_with_from_number_and_basic_auth() {
    let (base_url, captured) = spawn_twilio_mock(
        "201 Created",
        r#"{"sid":"SM111222333","status":"queued"}"#.to_owned(),
    )
    .await;

    let provider = TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "ACtest001".to_owned(),
        auth_token: "tok-secret-001".to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: None,
        api_base_url: base_url,
    });

    let receipt = provider
        .send_otp("+14155552671", "482910", None)
        .await
        .expect("twilio send_otp succeeds");

    assert_eq!(receipt.provider_message_id, "SM111222333");
    assert!(receipt.rendered_body.contains("482910"));

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/2010-04-01/Accounts/ACtest001/Messages.json");
    let expected_auth = format!(
        "Basic {}",
        B64_STANDARD.encode("ACtest001:tok-secret-001")
    );
    assert_eq!(req.authorization.as_deref(), Some(expected_auth.as_str()));
    assert_eq!(req.form.get("To").map(String::as_str), Some("+14155552671"));
    assert_eq!(
        req.form.get("From").map(String::as_str),
        Some("+14155550100")
    );
    assert!(!req.form.contains_key("MessagingServiceSid"));
    assert_eq!(
        req.form.get("Body").map(String::as_str),
        Some("Your Ace Kicker verification code is 482910.")
    );
}

#[tokio::test]
async fn twilio_sms_prefers_messaging_service_sid_and_renders_india_dlt() {
    let (base_url, captured) = spawn_twilio_mock(
        "201 Created",
        r#"{"sid":"SM999888777","status":"queued"}"#.to_owned(),
    )
    .await;

    let provider = TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "ACtest002".to_owned(),
        auth_token: "tok-secret-002".to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: Some("MGservice002".to_owned()),
        api_base_url: base_url,
    });

    // +91 without DLT fails closed before making HTTP call.
    let missing_dlt = provider.send_otp("+919876543210", "654321", None).await;
    assert!(matches!(missing_dlt, Err(AuthError::DltConfigurationMissing(_))));
    assert!(captured.lock().unwrap().is_empty());

    let dlt = DltConfig::default_india_sandbox();
    let receipt = provider
        .send_otp("+919876543210", "654321", Some(&dlt))
        .await
        .expect("twilio +91 DLT succeeds");
    assert_eq!(receipt.provider_message_id, "SM999888777");
    assert_eq!(
        receipt.rendered_body,
        "Your Ace Kicker verification code is 654321. Valid for 5 minutes."
    );

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(
        req.form.get("MessagingServiceSid").map(String::as_str),
        Some("MGservice002")
    );
    assert!(!req.form.contains_key("From"));
    assert_eq!(
        req.form.get("Body").map(String::as_str),
        Some("Your Ace Kicker verification code is 654321. Valid for 5 minutes.")
    );
}

#[tokio::test]
async fn twilio_sms_sanitizes_upstream_4xx_and_5xx_errors() {
    let secret_token = "tok-never-leak-this";
    let phone = "+14155552671";
    let otp = "773311";

    let (base_400, _) = spawn_twilio_mock(
        "400 Bad Request",
        format!(r#"{{"code":21211,"message":"The 'To' number {phone} is invalid with otp {otp}"}}"#),
    )
    .await;
    let p400 = TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "ACerr1".to_owned(),
        auth_token: secret_token.to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: None,
        api_base_url: base_400,
    });
    let err400 = p400.send_otp(phone, otp, None).await.unwrap_err();
    match err400 {
        AuthError::SmsDeliveryFailed(msg) => {
            assert!(msg.contains("400"));
            assert!(msg.contains("21211"));
            assert!(!msg.contains(phone), "error leaked phone: {msg}");
            assert!(!msg.contains(otp), "error leaked OTP: {msg}");
            assert!(!msg.contains(secret_token), "error leaked auth token: {msg}");
        }
        other => panic!("expected SmsDeliveryFailed, got {other:?}"),
    }

    let (base_500, _) = spawn_twilio_mock(
        "500 Internal Server Error",
        format!(r#"{{"error":"upstream crash for {phone}"}}"#),
    )
    .await;
    let p500 = TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "ACerr2".to_owned(),
        auth_token: secret_token.to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: None,
        api_base_url: base_500,
    });
    let err500 = p500.send_otp(phone, otp, None).await.unwrap_err();
    match err500 {
        AuthError::SmsDeliveryFailed(msg) => {
            assert!(msg.contains("500"));
            assert!(!msg.contains(phone), "error leaked phone: {msg}");
            assert!(!msg.contains(otp), "error leaked OTP: {msg}");
            assert!(!msg.contains(secret_token), "error leaked auth token: {msg}");
        }
        other => panic!("expected SmsDeliveryFailed, got {other:?}"),
    }
}

#[tokio::test]
async fn stub_india_dlt_provider_does_not_leak_raw_phone_in_receipt_id() {
    let stub = StubIndiaDltSmsProvider;
    let dlt = DltConfig::default_india_sandbox();
    let receipt = stub
        .send_otp("+919876543210", "123456", Some(&dlt))
        .await
        .expect("stub succeeds");
    assert!(receipt.provider_message_id.starts_with("stub-dlt-"));
    assert!(!receipt.provider_message_id.contains("9876543210"));
}
