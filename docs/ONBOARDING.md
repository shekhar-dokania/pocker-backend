# Day 1 Engineering Onboarding

Welcome to **Ace Kicker**. Follow this checklist to get all three repos running locally and verify you have the right access.

## 1. Request Access

Ask the project owner for invites to:
- **GitHub:** `shekhar-dokania/pocker-backend`, `shekhar-dokania/poker-ios`, `shekhar-dokania/poker-android`
- **Neon Console:** project `club-poker-prod`
- **Fly.io:** app `club-poker-backend` (only if deploying backend)
- **Grafana Cloud:** `https://pinkpiano1301.grafana.net` (Viewer or Editor)
- **Sentry:** error/hang investigation
- **App Store Connect & Google Play Console:** mobile releases (if releasing builds)

See [LINKS.md](./LINKS.md) for every URL and identifier.

## 2. Clone All Three Repos

```bash
mkdir -p ~/workspace && cd ~/workspace
git clone git@github.com:shekhar-dokania/pocker-backend.git poker-backend
git clone git@github.com:shekhar-dokania/poker-ios.git poker-ios
git clone git@github.com:shekhar-dokania/poker-android.git poker-android
```

*(Note: `pocker-backend` uses Git's SHA-256 object format. Keep Git updated locally.)*

## 3. Install Local Tooling

- **Backend:** Rust (`rustup`), `flyctl` (optional, for deploys), Docker (for local Postgres if running server locally)
- **iOS:** Xcode (macOS), `~/.appstoreconnect/clubpoker_asc.env` (for device signing & TestFlight uploads — ask owner privately, never commit)
- **Android:** Android Studio / JDK 17+, Android SDK (`~/Library/Android/sdk/platform-tools/adb`)

## 4. Verify Everything Builds & Tests Pass

### Backend
```bash
cd ~/workspace/poker-backend
cargo test -p poker-history
cargo test -p poker-pg --lib
```

### Android
```bash
cd ~/workspace/poker-android
./gradlew :app:testDebugUnitTest --console=plain
```

### iOS (Simulator)
```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild \
  -project ~/workspace/poker-ios/ClubPoker.xcodeproj \
  -scheme ClubPoker -configuration Debug \
  -destination 'platform=iOS Simulator,name=iPad Pro 11-inch (M5)' \
  -derivedDataPath /tmp/ClubPokerSimBuild build
rm -rf /tmp/ClubPokerSimBuild
```

## 5. Team Conventions

- **Never commit secrets** (`.env*`, `.p8`, `.jks`, passwords, tokens).
- **Don't stage dirty IDE files** (`poker-android/.idea/deploymentTargetSelector.xml`, `poker-ios/ClubPoker.xcodeproj/xcshareddata/xcschemes/*.xcscheme`).
- **Clean temp iOS build folders** (`/tmp/ClubPokerSimBuild`, `/tmp/ClubPokerDeviceBuild`, `poker-ios/build/TestFlight`) after builds.
- **Keep backend deploys & store releases intentional** — verify changes on physical devices first, then follow [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md).
- **Chaos test gate in CI:** `poker-sim` runs 200 hands with 20% WebSocket frame drops, latency/jitter, duplicate action bursts, and forced disconnects — zero chip/card/billing errors required.
