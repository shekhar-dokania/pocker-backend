# Social & Phone Login Setup Guide (Phone OTP, Google, Apple, & Facebook)

This guide documents the exact environment variables, SMS/DLT parameters, OAuth client IDs, redirect URIs, and mobile client configurations required to run Club Poker with local dev login or live production credentials for **Phone Number (Twilio SMS OTP)**, **Google**, **Sign in with Apple**, and **Facebook**.

---

## 1. Backend Environment Variables

### 1.1 Core JWT, Runtime, & Dev Login

| Variable | Required | Default | Description |
|---|---|---|---|
| `DATABASE_URL` | Yes | — | PostgreSQL connection string (local: `postgres://poker:poker_dev_password@127.0.0.1:5432/poker`). |
| `POKER_BIND_ADDR` | No | `0.0.0.0:8443` | HTTP/WebSocket bind address. |
| `POKER_ALLOW_INSECURE_PLAINTEXT` | Local only | `false` | Set `true` only for local plaintext HTTP/WS (`http://0.0.0.0:8443`) without TLS certs. |
| `POKER_JWT_SECRET` | Prod: Yes | Dev fallback if plaintext | HS256 JWT signing key (minimum 32 random bytes in production). |
| `POKER_JWT_ISSUER` | No | `poker-backend` | Expected `iss` claim in access JWTs. |
| `POKER_JWT_ACCESS_TTL_SECS` | No | `900` | Access JWT lifetime in seconds (15 minutes). |
| `POKER_JWT_REFRESH_TTL_SECS` | No | `2592000` | Rotating refresh token lifetime in seconds (30 days). |
| `POKER_ALLOW_DEV_LOGIN` | No | `false` | Enables passwordless `POST /v1/auth/dev` alongside social login (`true` for local dev). |
| `POKER_PUBLIC_BASE_URL` | Prod: Recommended | — | External HTTPS origin (e.g. `https://api.example.com`) used to auto-derive OAuth callback redirect URIs. |

### 1.2 Google OAuth / OIDC

| Variable | Required | Default | Description |
|---|---|---|---|
| `POKER_GOOGLE_CLIENT_ID` | Yes (or `_IDS`) | — | Primary Google **Web Application** OAuth Client ID (used as `client_id` in `GET /v1/auth/providers` and Android `GetGoogleIdOption`). |
| `POKER_GOOGLE_CLIENT_IDS` | Recommended | — | Comma-separated list of all accepted `aud` client IDs (Web + iOS + Android). Merged with `POKER_GOOGLE_CLIENT_ID`, `_IOS_CLIENT_ID`, and `_ANDROID_CLIENT_ID`. |
| `POKER_GOOGLE_IOS_CLIENT_ID` | For iOS native PKCE | — | Google **iOS** OAuth Client ID (`<id>.apps.googleusercontent.com`). |
| `POKER_GOOGLE_ANDROID_CLIENT_ID` | Optional | — | Google **Android** OAuth Client ID (also included in accepted `aud` list). |
| `POKER_GOOGLE_CLIENT_SECRET` | For Web code exchange | — | Google **Web** OAuth Client Secret. Only sent to Google when exchanging a code for the Web client ID (never sent for public iOS/Android client IDs). |
| `POKER_GOOGLE_REDIRECT_URI` | No | `{POKER_PUBLIC_BASE_URL}/v1/auth/google/callback` | HTTPS relay redirect URI for browser PKCE fallback. |
| `POKER_GOOGLE_JWKS_URL` | No | `https://www.googleapis.com/oauth2/v3/certs` | Google OIDC JWKS endpoint. |
| `POKER_GOOGLE_TOKEN_URL` | No | `https://oauth2.googleapis.com/token` | Google OAuth2 token exchange endpoint. |

### 1.3 Sign in with Apple

> **Important:** Sign in with Apple uses **`POKER_APPLE_AUTH_KEY_ID`** and **`POKER_APPLE_AUTH_PRIVATE_KEY_PEM`**. These are intentionally separate from the App Store Connect IAP variables (`POKER_APPLE_KEY_ID`, `POKER_APPLE_PRIVATE_KEY_PEM`, `POKER_APPLE_ISSUER_ID`).

| Variable | Required | Default | Description |
|---|---|---|---|
| `POKER_APPLE_BUNDLE_ID` | Yes (iOS native) | — | iOS App Bundle ID (`com.example.clubpoker`), accepted as a valid Apple ID token `aud`. |
| `POKER_APPLE_SERVICES_ID` | Yes (Web/Android) | — | Apple **Services ID** (`com.example.clubpoker.signin`) used for browser OAuth on Android/Web. |
| `POKER_APPLE_CLIENT_IDS` | Recommended | — | Comma-separated accepted Apple `aud` values (merged with `POKER_APPLE_BUNDLE_ID` and `POKER_APPLE_SERVICES_ID`). |
| `POKER_APPLE_TEAM_ID` | For code exchange | — | 10-character Apple Developer Team ID (`iss` in ES256 `client_secret` JWT). |
| `POKER_APPLE_AUTH_KEY_ID` | For code exchange | — | 10-character Sign in with Apple `.p8` Key ID (`kid` in ES256 `client_secret` JWT). |
| `POKER_APPLE_AUTH_PRIVATE_KEY_PEM` | For code exchange | — | PKCS#8 `.p8` private key PEM for Sign in with Apple (supports `\n`-escaped single-line env vars). |
| `POKER_APPLE_REDIRECT_URI` | No | `{POKER_PUBLIC_BASE_URL}/v1/auth/apple/callback` | HTTPS Return URL registered in Apple Services ID (`form_post` / query relay to `clubpoker://auth/apple`). |
| `POKER_APPLE_JWKS_URL` | No | `https://appleid.apple.com/auth/keys` | Apple OIDC JWKS endpoint (used for both ID tokens and S2S revocation notifications). |
| `POKER_APPLE_TOKEN_URL` | No | `https://appleid.apple.com/auth/token` | Apple OAuth2 authorization code exchange endpoint. |

### 1.4 Facebook Login (OIDC Limited Login & Graph API PKCE)

| Variable | Required | Default | Description |
|---|---|---|---|
| `POKER_FACEBOOK_APP_ID` | Yes | — | Meta / Facebook App ID. Enables Facebook Login and Limited Login OIDC (`aud == app_id`). |
| `POKER_FACEBOOK_APP_SECRET` | For OAuth/Graph | — | Meta App Secret. Required for `code` exchange and `access_token` Graph verification (`debug_token` + `appsecret_proof` on `/me`). Without it, OAuth/Graph fails closed (`501 facebook_oauth_not_configured`). |
| `POKER_FACEBOOK_CLIENT_TOKEN` | Optional (client) | — | Meta Client Token (kept server-side / redacted in logs). |
| `POKER_FACEBOOK_REDIRECT_URI` | No | `{POKER_PUBLIC_BASE_URL}/v1/auth/facebook/callback` (else `clubpoker://auth/facebook`) | HTTPS redirect URI required by Meta Live mode, relaying to `clubpoker://auth/facebook`. |
| `POKER_FACEBOOK_JWKS_URL` | No | `https://www.facebook.com/.well-known/oauth/openid/jwks/` | Facebook Limited Login OIDC JWKS endpoint. |
| `POKER_FACEBOOK_GRAPH_URL` | No | `https://graph.facebook.com/v20.0` | Facebook Graph API base URL. |

> **Security invariant (SEC-06):** Facebook identities (both Limited Login OIDC and Graph `/me`) always persist `email_verified = false` and never auto-link onto existing Google or Apple accounts by email match. Only Google and Apple cryptographically attested non-relay verified emails are eligible for automatic cross-provider account linking.

### 1.5 Phone Number Login (Twilio SMS OTP & India `+91` DLT)

| Variable | Required | Default | Description |
|---|---|---|---|
| `POKER_TWILIO_ACCOUNT_SID` | Prod phone auth | — | Twilio Account SID (`AC...`). |
| `POKER_TWILIO_AUTH_TOKEN` | Prod phone auth | — | Twilio Auth Token (redacted in `Debug` logs). |
| `POKER_TWILIO_FROM_NUMBER` | Unless MessagingServiceSid set | — | E.164 sender phone number (`From` parameter). |
| `POKER_TWILIO_MESSAGING_SERVICE_SID` | Unless FromNumber set | — | Twilio Messaging Service SID (`MG...`). |
| `POKER_TWILIO_API_BASE_URL` | No | `https://api.twilio.com` | Override for local HTTP mock testing. |
| `POKER_OTP_HMAC_KEY` | No | Derived from `POKER_JWT_SECRET` | Optional dedicated key/64-char hex for `phone_otp_challenges` and `phone_otp_rate_limits` HMAC digests. |
| `POKER_PHONE_ALLOWED_COUNTRY_CODES` | No | `""` (all valid E.164) | Comma-separated numeric calling codes (e.g. `1,91,44`). Empty allows all valid international E.164 numbers. |
| `POKER_INDIA_DLT_ENTITY_ID` | For `+91` SMS | — | Registered Indian Telecom DLT Principal Entity ID. |
| `POKER_INDIA_DLT_SENDER_ID` | For `+91` SMS | — | Registered 6-character alphanumeric DLT Sender ID. |
| `POKER_INDIA_DLT_TEMPLATE_ID` | For `+91` SMS | — | Registered DLT Content Template ID. |
| `POKER_INDIA_DLT_TEMPLATE_TEXT` | No | `Your Ace Kicker verification code is {#var#}. Valid for 5 minutes.` | Approved DLT template containing `{#var#}`. |
| `POKER_ALLOW_DEV_SMS_STUB` | Local dev only | `false` | Enables `StubIndiaDltSmsProvider` **only** when `POKER_ALLOW_DEV_LOGIN=true` and Twilio is unset. |

> **Fail-closed validation:** Partial Twilio or partial India DLT env configurations abort startup in `ServerConfig::validate()`. If Twilio is configured without India DLT variables, `+91` requests fail closed (`400 phone_region_unsupported`) and `GET /v1/auth/providers` sets `phone.india_dlt_enabled = false`. Unauthenticated phone verification never auto-links onto existing social accounts; signed-in account linking uses `POST /v1/auth/phone/link`.

---

## 2. Provider Console Setup & Exact Redirect URIs

Replace `<api-host>` with your public HTTPS API host (for example `api.example.com`).

### 2.1 Google Cloud Console
1. Open **Google Cloud Console → APIs & Services → Credentials** and configure the **OAuth consent screen** (`openid`, `email`, `profile`).
2. Create three OAuth 2.0 Client IDs:
   - **Web application**:
     - Authorized redirect URI: `https://<api-host>/v1/auth/google/callback`
     - Copy **Client ID** → `POKER_GOOGLE_CLIENT_ID` and **Client Secret** → `POKER_GOOGLE_CLIENT_SECRET`.
   - **Android**:
     - Package name: `com.example.clubpoker`
     - SHA-1 signing certificate fingerprint (from `./gradlew signingReport` for debug/release keystores).
     - Copy **Client ID** → `POKER_GOOGLE_ANDROID_CLIENT_ID`.
   - **iOS**:
     - Bundle ID: `com.example.clubpoker`
     - Copy **Client ID** → `POKER_GOOGLE_IOS_CLIENT_ID` (and note its reversed client ID `com.googleusercontent.apps.<id>` for iOS `Info.plist`).
     - Google iOS native PKCE redirect URI: `com.googleusercontent.apps.<id>:/oauthredirect`
3. Set `POKER_GOOGLE_CLIENT_IDS="<web-id>,<ios-id>,<android-id>"`.

### 2.2 Apple Developer Portal
1. In **Certificates, Identifiers & Profiles → Identifiers**, select your App ID (`com.example.clubpoker`) and enable **Sign in with Apple**.
   - Set `POKER_APPLE_BUNDLE_ID="com.example.clubpoker"`.
2. Create a **Services ID** (e.g. `com.example.clubpoker.signin`) and enable **Sign in with Apple**:
   - Primary App ID: `com.example.clubpoker`
   - Domains and Subdomains: `<api-host>`
   - Return URLs: `https://<api-host>/v1/auth/apple/callback`
   - **Server-to-Server Notification Endpoint**: `https://<api-host>/v1/auth/apple/revocation`
   - Set `POKER_APPLE_SERVICES_ID="com.example.clubpoker.signin"` and `POKER_APPLE_CLIENT_IDS="com.example.clubpoker,com.example.clubpoker.signin"`.
3. Under **Keys**, create a new key with **Sign in with Apple** enabled, download the `.p8` file, and record:
   - `POKER_APPLE_TEAM_ID` (your 10-char Team ID)
   - `POKER_APPLE_AUTH_KEY_ID` (the new Key ID)
   - `POKER_APPLE_AUTH_PRIVATE_KEY_PEM` (contents of the `.p8` file).

### 2.3 Meta / Facebook Developer Portal
1. Open **Meta for Developers → App Dashboard** and add the **Facebook Login** product.
2. Under **Facebook Login → Settings**:
   - Enable **Client OAuth Login** and **Web OAuth Login**.
   - Add **Valid OAuth Redirect URIs**: `https://<api-host>/v1/auth/facebook/callback`
3. Under **App Settings → Basic**, copy:
   - **App ID** → `POKER_FACEBOOK_APP_ID`
   - **App Secret** → `POKER_FACEBOOK_APP_SECRET`
   - (Optional) **Client Token** (`App Settings → Advanced`) → `POKER_FACEBOOK_CLIENT_TOKEN`.
4. Switch the app to **Live** mode when ready for non-developer test accounts.

---

## 3. Mobile Client Configuration

### 3.1 Android (`/Users/shekhar/workspace/poker-android`)
1. **`local.properties`** (or Gradle property):
   ```properties
   GOOGLE_WEB_CLIENT_ID=<your-google-web-client-id>.apps.googleusercontent.com
   ```
   (When `GET /v1/auth/providers` returns `google.client_id`, the app also discovers the Web Client ID dynamically from the server.)
2. **SHA-1 Fingerprint**: Register both your debug keystore SHA-1 and Play App Signing / release keystore SHA-1 in Google Cloud Console for package `com.example.clubpoker`.
3. **`AndroidManifest.xml`**: `MainActivity` (`android:launchMode="singleTop"`) handles `clubpoker://auth` redirects from Custom Tabs (`clubpoker://auth/google`, `clubpoker://auth/apple`, `clubpoker://auth/facebook`) separately from club invite links (`clubpoker://join/*`).

### 3.2 iOS (`/Users/shekhar/workspace/poker-ios`)
1. **`Sources/ClubPokerApp/Info.plist`** (`CFBundleURLTypes`):
   - `clubpoker` scheme is registered for backend OAuth callback relays (`clubpoker://auth/facebook`, `clubpoker://auth/google`).
   - When using a live Google iOS Client ID (`POKER_GOOGLE_IOS_CLIENT_ID`), also add its reversed client ID scheme to `CFBundleURLTypes`:
     ```xml
     <string>com.googleusercontent.apps.<your-ios-client-id-prefix></string>
     ```
2. **Signing & Capabilities (`Sign in with Apple`)**:
   - `ClubPokerDebug.entitlements` (generated by `ruby scripts/generate_xcodeproj.rb`) includes `com.apple.developer.applesignin` (`Default`).
   - For **Release / TestFlight / App Store** builds, ensure the Release entitlements file and provisioning profile also have the **Sign in with Apple** capability enabled in Xcode.

---

## 4. Local-Only Development Startup Command

Run `poker-serverd` locally on `http://0.0.0.0:8443` against local PostgreSQL with `POKER_ALLOW_DEV_LOGIN=true` (and optional social credentials):

```bash
cd /Users/shekhar/workspace/poker-backend

DATABASE_URL="postgres://poker:poker_dev_password@127.0.0.1:5432/poker" \
POKER_BIND_ADDR="0.0.0.0:8443" \
POKER_ALLOW_INSECURE_PLAINTEXT="true" \
POKER_ALLOW_DEV_LOGIN="true" \
POKER_PUBLIC_BASE_URL="http://127.0.0.1:8443" \
POKER_JWT_SECRET="local-dev-insecure-jwt-secret-change-in-prod" \
POKER_JWT_ACCESS_TTL_SECS="900" \
POKER_JWT_REFRESH_TTL_SECS="2592000" \
cargo run --bin poker-serverd
```

To test live social providers locally alongside dev login, export the provider variables above (`POKER_GOOGLE_*`, `POKER_APPLE_*`, `POKER_FACEBOOK_*`) in the same command.
