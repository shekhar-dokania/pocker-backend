# Ace Kicker — Backend (`poker-backend`)

Authoritative Rust WebSocket + HTTP game server, PostgreSQL migrations, CI/CD, and operations hub for **Ace Kicker: Poker with Friends**.

```mermaid
flowchart LR
    iOS["iOS App\n(poker-ios)"]
    AND["Android App\n(poker-android)"]
    FLY["Fly.io\nclub-poker-backend\n(acekicker.app)"]
    NEON["Neon Postgres\nclub-poker-prod"]
    GRAF["Grafana Cloud\nCEO Scorecard"]
    SEN["Sentry\nErrors & Hangs"]
    GH["GitHub Actions\nCI & Daily Digest"]

    iOS & AND --> FLY
    FLY --> NEON
    FLY --> SEN
    NEON -- "grafana_ro (read-only)" --> GRAF
    GH --> NEON & SEN
```

## Documentation Hub

| Document | Purpose |
| :--- | :--- |
| [docs/ONBOARDING.md](./docs/ONBOARDING.md) | Day 1 setup checklist across all 3 repos (accounts, local tools, tests) |
| [docs/LINKS.md](./docs/LINKS.md) | Single directory of consoles, URLs, app IDs, and secret *names* (no secrets) |
| [docs/RUNBOOKS.md](./docs/RUNBOOKS.md) | Operational playbooks: Fly, Neon, Grafana, Digest, Deep Links, Incidents |
| [docs/RELEASE_CHECKLIST.md](./docs/RELEASE_CHECKLIST.md) | Step-by-step Backend, iOS TestFlight (+ External), and Google Play release |
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | Full system & protocol architecture reference |
| [docs/SOCIAL_AUTH_SETUP.md](./docs/SOCIAL_AUTH_SETUP.md) | Apple / Google OAuth setup reference |
| [infra/grafana/README.md](./infra/grafana/README.md) | CEO Metrics Dashboard setup (Grafana Cloud + Neon `grafana_ro`) |

## Quick Health Checks

- Production API: `https://acekicker.app/healthz` and `https://acekicker.app/readyz`
- iOS Universal Links: `https://acekicker.app/.well-known/apple-app-site-association`
- Android App Links: `https://acekicker.app/.well-known/assetlinks.json`
- Shared Hand Web Page: `https://acekicker.app/h/<slug>`

## Repositories

- **Backend:** `poker-backend` (`shekhar-dokania/pocker-backend`)
- **iOS:** `poker-ios` (`shekhar-dokania/poker-ios`)
- **Android:** `poker-android` (`shekhar-dokania/poker-android`)
