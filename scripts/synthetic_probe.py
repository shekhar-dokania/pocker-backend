#!/usr/bin/env python3
"""Synthetic HTTP probe for Ace Kicker staging and production backends (stdlib-only).

Readonly mode checks health, readiness, remote config + ETag 304 revalidation,
prod safety flags, and mobile deep-link association files. Full staging mode
additionally exercises dev auth, stats entitlement, notifications, optional beta
credit purchase, and standalone table creation with guaranteed cleanup.

Usage:
  python3 scripts/synthetic_probe.py --env prod --readonly
  python3 scripts/synthetic_probe.py --env staging
  python3 scripts/synthetic_probe.py --env staging --base-url https://staging-api.acekicker.app --readonly
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple


DEFAULT_URLS = {
    "staging": "https://staging-api.acekicker.app",
    "prod": "https://api.acekicker.app",
}

USER_AGENT = "acekicker-synthetic-probe/1.0"
DEFAULT_TIMEOUT_SECS = 20
SYNTHETIC_DISPLAY_NAME = "SyntheticProbe"


class ProbeFailure(RuntimeError):
    """Raised when a synthetic probe assertion fails."""


def http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT_SECS,
) -> Tuple[int, Any, bytes]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data: Optional[bytes] = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()
    except urllib.error.URLError as err:
        raise ProbeFailure(f"{method} {url} network error: {err.reason}") from err


def parse_json_object(body: bytes, context: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ProbeFailure(f"{context}: invalid JSON ({exc})") from exc
    if not isinstance(parsed, dict):
        raise ProbeFailure(f"{context}: expected JSON object, got {type(parsed).__name__}")
    return parsed


def parse_json_any(body: bytes, context: str) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ProbeFailure(f"{context}: invalid JSON ({exc})") from exc


def http_get_with_wakeup(url: str, retries: int = 2) -> Tuple[int, Any, bytes]:
    """Allow a brief retry on Fly suspended-machine cold start."""
    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            status, headers, body = http_request("GET", url)
            if status in (502, 503, 504) and attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            return status, headers, body
        except ProbeFailure as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def run_readonly_checks(base_url: str, env_name: str) -> Dict[str, Any]:
    # 1. GET /healthz
    status, _, body = http_get_with_wakeup(f"{base_url}/healthz")
    if status != 200:
        raise ProbeFailure(f"GET /healthz expected 200, got {status}")
    health = parse_json_object(body, "GET /healthz")
    if health.get("status") != "ok":
        raise ProbeFailure(f"GET /healthz expected status=='ok', got {health.get('status')!r}")
    print(f"[PASS] GET /healthz -> 200 status=ok region={health.get('region', '?')}")

    # 2. GET /readyz
    status, _, body = http_request("GET", f"{base_url}/readyz")
    if status != 200:
        raise ProbeFailure(f"GET /readyz expected 200, got {status}")
    ready = parse_json_object(body, "GET /readyz")
    if ready.get("status") != "ready":
        raise ProbeFailure(f"GET /readyz expected status=='ready', got {ready.get('status')!r}")
    print("[PASS] GET /readyz -> 200 status=ready")

    # 3. GET /v1/config + ETag 304 check + prod security flags
    status, headers, body = http_request("GET", f"{base_url}/v1/config")
    if status != 200:
        raise ProbeFailure(f"GET /v1/config expected 200, got {status}")
    config = parse_json_object(body, "GET /v1/config")
    etag = headers.get("ETag")
    if not etag:
        raise ProbeFailure("GET /v1/config missing ETag header")
    if env_name == "prod":
        dev_login = config.get("auth", {}).get("dev_login_enabled")
        beta_purchase = config.get("billing", {}).get("beta_purchase_enabled")
        if dev_login is not False:
            raise ProbeFailure(f"PROD invariant failed: auth.dev_login_enabled={dev_login!r} (expected False)")
        if beta_purchase is not False:
            raise ProbeFailure(
                f"PROD invariant failed: billing.beta_purchase_enabled={beta_purchase!r} (expected False)"
            )
    status_304, _, _ = http_request("GET", f"{base_url}/v1/config", headers={"If-None-Match": etag})
    if status_304 != 304:
        raise ProbeFailure(f"GET /v1/config with If-None-Match expected 304, got {status_304}")
    if env_name == "prod":
        print("[PASS] GET /v1/config -> 200 + ETag 304 + prod flags disabled")
    else:
        print("[PASS] GET /v1/config -> 200 + ETag 304")

    # 4. Apple App Site Association
    status, _, body = http_request("GET", f"{base_url}/.well-known/apple-app-site-association")
    if status != 200:
        raise ProbeFailure(f"GET /.well-known/apple-app-site-association expected 200, got {status}")
    aasa = parse_json_any(body, "GET /.well-known/apple-app-site-association")
    if not isinstance(aasa, dict) or "applinks" not in aasa:
        raise ProbeFailure("GET /.well-known/apple-app-site-association missing 'applinks' key")
    print("[PASS] GET /.well-known/apple-app-site-association -> 200 valid JSON")

    # 5. Android Asset Links
    status, _, body = http_request("GET", f"{base_url}/.well-known/assetlinks.json")
    if status != 200:
        raise ProbeFailure(f"GET /.well-known/assetlinks.json expected 200, got {status}")
    assetlinks = parse_json_any(body, "GET /.well-known/assetlinks.json")
    if not isinstance(assetlinks, list) or not assetlinks:
        raise ProbeFailure("GET /.well-known/assetlinks.json expected non-empty JSON array")
    print("[PASS] GET /.well-known/assetlinks.json -> 200 valid JSON")

    return config


def run_staging_write_checks(base_url: str, remote_config: Dict[str, Any]) -> None:
    # 1. Dev login (synthetic display_name <= 32 chars; never log access_token).
    status, _, body = http_request(
        "POST",
        f"{base_url}/v1/auth/dev",
        json_body={"display_name": SYNTHETIC_DISPLAY_NAME},
    )
    if status != 200:
        raise ProbeFailure(f"POST /v1/auth/dev expected 200, got {status}")
    auth = parse_json_object(body, "POST /v1/auth/dev")
    token = auth.get("access_token")
    if not isinstance(token, str) or not token:
        raise ProbeFailure("POST /v1/auth/dev missing access_token")
    auth_headers = {"Authorization": f"Bearer {token}"}
    print(f"[PASS] POST /v1/auth/dev -> 200 user_id={auth.get('user_id', '?')}")

    # 2. Stats entitlement (respect remote_config.stats.enabled feature gate).
    stats_enabled = bool(remote_config.get("stats", {}).get("enabled"))
    status, _, body = http_request("GET", f"{base_url}/v1/stats/entitlement", headers=auth_headers)
    if status == 200:
        parse_json_object(body, "GET /v1/stats/entitlement")
        print("[PASS] GET /v1/stats/entitlement -> 200")
    elif not stats_enabled and status == 403:
        err = parse_json_object(body, "GET /v1/stats/entitlement")
        if err.get("error") != "stats_disabled":
            raise ProbeFailure(f"GET /v1/stats/entitlement unexpected 403 error={err.get('error')!r}")
        print("[PASS] GET /v1/stats/entitlement -> 403 stats_disabled (feature gated off)")
    else:
        raise ProbeFailure(f"GET /v1/stats/entitlement expected 200 (stats_enabled={stats_enabled}), got {status}")

    # 3. Notifications inbox.
    status, _, body = http_request("GET", f"{base_url}/v1/notifications", headers=auth_headers)
    if status != 200:
        raise ProbeFailure(f"GET /v1/notifications expected 200, got {status}")
    notif = parse_json_object(body, "GET /v1/notifications")
    if not isinstance(notif.get("notifications"), list):
        raise ProbeFailure("GET /v1/notifications missing 'notifications' list")
    print("[PASS] GET /v1/notifications -> 200")

    # 4. Wallet check + beta sandbox purchase if credits are low.
    status, _, body = http_request("GET", f"{base_url}/v1/billing/wallet", headers=auth_headers)
    if status != 200:
        raise ProbeFailure(f"GET /v1/billing/wallet expected 200, got {status}")
    wallet = parse_json_object(body, "GET /v1/billing/wallet")
    balance = wallet.get("balance_centi_credits", 0)
    if not isinstance(balance, int):
        raise ProbeFailure(f"GET /v1/billing/wallet unexpected balance_centi_credits={balance!r}")
    if balance < 200:
        status, _, body = http_request(
            "POST",
            f"{base_url}/v1/billing/purchase",
            headers=auth_headers,
            json_body={
                "product_sku": "pack_starter_10",
                "provider": "beta_sandbox",
                "idempotency_key": f"synthetic-probe-{int(time.time())}",
            },
        )
        if status != 200:
            raise ProbeFailure(f"POST /v1/billing/purchase expected 200, got {status}")
        purchase = parse_json_object(body, "POST /v1/billing/purchase")
        new_balance = purchase.get("new_balance_centi_credits")
        print(f"[PASS] POST /v1/billing/purchase -> 200 new_balance={new_balance}")
    else:
        print(f"[PASS] GET /v1/billing/wallet -> 200 balance_centi_credits={balance}")

    # 5. Create standalone table and ALWAYS delete it in finally.
    table_id: Optional[Any] = None
    cleanup_error: Optional[str] = None
    try:
        status, _, body = http_request(
            "POST",
            f"{base_url}/v1/tables/standalone",
            headers=auth_headers,
            json_body={
                "table_name": "Synthetic Probe",
                "variant": "nlh",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 400,
                "max_buyin": 2000,
            },
        )
        if status not in (200, 201):
            raise ProbeFailure(f"POST /v1/tables/standalone expected 201, got {status}")
        created = parse_json_object(body, "POST /v1/tables/standalone")
        table_id = created.get("table_id")
        if table_id is None:
            raise ProbeFailure("POST /v1/tables/standalone missing table_id")
        print(f"[PASS] POST /v1/tables/standalone -> {status} table_id={table_id}")

        status, _, body = http_request("GET", f"{base_url}/v1/tables/{table_id}", headers=auth_headers)
        if status != 200:
            raise ProbeFailure(f"GET /v1/tables/{table_id} expected 200, got {status}")
        parse_json_object(body, f"GET /v1/tables/{table_id}")
        print(f"[PASS] GET /v1/tables/{table_id} -> 200")
    finally:
        if table_id is not None:
            try:
                status, _, body = http_request(
                    "DELETE", f"{base_url}/v1/tables/{table_id}", headers=auth_headers
                )
                if status not in (200, 202):
                    cleanup_error = f"DELETE /v1/tables/{table_id} expected 200/202, got {status}"
                else:
                    deleted = parse_json_object(body, f"DELETE /v1/tables/{table_id}")
                    if deleted.get("status") not in ("terminated", "terminating_after_hand"):
                        cleanup_error = (
                            f"DELETE /v1/tables/{table_id} unexpected status={deleted.get('status')!r}"
                        )
                    else:
                        print(f"[PASS] DELETE /v1/tables/{table_id} -> {status} status={deleted.get('status')}")
            except Exception as exc:
                cleanup_error = f"DELETE /v1/tables/{table_id} failed: {exc}"

    if cleanup_error:
        raise ProbeFailure(cleanup_error)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic HTTP probe for Ace Kicker")
    parser.add_argument("--env", required=True, choices=("staging", "prod"), help="Target environment")
    parser.add_argument("--base-url", help="Override base URL for the target environment")
    parser.add_argument("--readonly", action="store_true", help="Run read-only checks only")
    args = parser.parse_args(argv)

    if args.env == "prod" and not args.readonly:
        print("Refusing to run write probes against prod. Pass --readonly.", file=sys.stderr)
        return 2

    base_url = (args.base_url or DEFAULT_URLS[args.env]).rstrip("/")
    mode = "readonly" if args.readonly else "full"
    print(f"Running synthetic probe env={args.env} mode={mode} base_url={base_url}")

    try:
        config = run_readonly_checks(base_url, args.env)
        if args.env == "staging" and not args.readonly:
            run_staging_write_checks(base_url, config)
    except ProbeFailure as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    print(f"synthetic_probe ({args.env}, {mode}): PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
