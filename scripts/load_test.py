#!/usr/bin/env python3
"""Reusable multi-stage WebSocket + table load test for AceKicker / Club Poker."""
from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

FLYCTL = "/opt/homebrew/opt/flyctl/bin/flyctl"


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_str(field: int, val: str) -> bytes:
    b = val.encode("utf-8")
    return varint((field << 3) | 2) + varint(len(b)) + b


def pb_varint(field: int, val: int) -> bytes:
    return varint((field << 3) | 0) + varint(val)


def encode_join_or_resume(msg_id: int, table_id: str, jwt: str) -> bytes:
    join = (
        pb_str(1, table_id)
        + pb_str(2, jwt)
        + pb_varint(3, 0)
        + pb_varint(4, 1)
        + pb_varint(5, 1)
    )
    return pb_varint(1, msg_id) + varint((2 << 3) | 2) + varint(len(join)) + join


def http_req(base_url: str, method: str, path: str, token: str | None = None, body: dict | None = None):
    url = base_url.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            ms = (time.monotonic() - t0) * 1000.0
            return resp.status, json.loads(raw) if raw else {}, ms
    except urllib.error.HTTPError as e:
        ms = (time.monotonic() - t0) * 1000.0
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"raw": raw.decode(errors="replace")}
        return e.code, parsed, ms


def measure_fly_vm(fly_app: str) -> dict[str, str]:
    if not fly_app:
        return {}
    cmd = [
        FLYCTL, "ssh", "console", "-a", fly_app, "-C",
        "sh -c 'for p in /proc/[0-9]*; do if grep -q poker-serverd \"$p/comm\" 2>/dev/null; then grep -E \"VmRSS|VmHWM|Threads\" \"$p/status\"; fi; done; grep -E \"MemTotal|MemAvailable\" /proc/meminfo'"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    info = {}
    for line in res.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


def ws_send_frame(sock, opcode: int, payload: bytes):
    mask_key = os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


class WsWorker(threading.Thread):
    def __init__(self, host: str, port: int, use_tls: bool, table_id: str, jwt: str, msg_id: int):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.table_id = table_id
        self.jwt = jwt
        self.msg_id = msg_id
        self.stop_event = threading.Event()
        self.connected = False
        self.error = None
        self.sock = None

    def run(self):
        try:
            raw = socket.create_connection((self.host, self.port), timeout=15)
            if self.use_tls:
                ctx = ssl.create_default_context()
                self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
            else:
                self.sock = raw
            key = base64.b64encode(os.urandom(16)).decode()
            req = (
                f"GET /ws HTTP/1.1\r\n"
                f"Host: {self.host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            self.sock.sendall(req.encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise RuntimeError("EOF during WS upgrade")
                buf += chunk
            status_line = buf.split(b"\r\n", 1)[0]
            if b"101" not in status_line:
                raise RuntimeError(f"WS upgrade failed: {status_line}")
            self.connected = True
            ws_send_frame(self.sock, 0x2, encode_join_or_resume(self.msg_id, self.table_id, self.jwt))
            self.sock.settimeout(1.0)
            while not self.stop_event.is_set():
                try:
                    hdr = self.sock.recv(2)
                    if not hdr:
                        break
                    opcode = hdr[0] & 0x0F
                    plen = hdr[1] & 0x7F
                    if plen == 126:
                        plen = struct.unpack("!H", self.sock.recv(2))[0]
                    elif plen == 127:
                        plen = struct.unpack("!Q", self.sock.recv(8))[0]
                    data = b""
                    while len(data) < plen:
                        data += self.sock.recv(plen - len(data))
                    if opcode == 0x9:
                        ws_send_frame(self.sock, 0xA, data)
                    elif opcode == 0x8:
                        break
                except socket.timeout:
                    continue
        except Exception as e:
            self.error = str(e)
        finally:
            self.connected = False
            if self.sock:
                try:
                    self.sock.close()
                except Exception:
                    pass


def main():
    parser = argparse.ArgumentParser(description="Run a multi-stage poker-server WebSocket load ramp.")
    parser.add_argument("--base-url", default="https://staging-api.acekicker.app", help="Target server HTTP base URL")
    parser.add_argument("--fly-app", default="club-poker-sandbox", help="Fly app name for VM RSS sampling (empty to skip)")
    parser.add_argument("--stages", default="5,15,30", help="Comma-separated concurrent table counts per stage")
    parser.add_argument("--players-per-table", type=int, default=4, help="Seated players & WS connections per table (2..9)")
    parser.add_argument("--users", type=int, default=12, help="Synthetic dev users to provision")
    args = parser.parse_args()

    parsed = urllib.parse.urlparse(args.base_url)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    stages = [int(x.strip()) for x in args.stages.split(",") if x.strip()]

    st, _, ready_ms = http_req(args.base_url, "GET", "/readyz")
    print(f"Baseline /readyz: HTTP {st} ({ready_ms:.1f}ms)")
    if args.fly_app:
        print("Baseline VM:", measure_fly_vm(args.fly_app))

    users = []
    ts = int(time.time())
    for i in range(args.users):
        st, body, _ = http_req(
            args.base_url, "POST", "/v1/auth/dev",
            body={"phone": f"+1415999{ts % 10000:04d}{i:02d}", "display_name": f"LoadBot{i}"}
        )
        if st != 200:
            raise RuntimeError(f"dev auth failed: {st} {body}")
        tok = body["access_token"]
        uid = body["user_id"]
        for k in range(5):
            st_p, _, _ = http_req(
                args.base_url,
                "POST",
                "/v1/billing/purchase",
                token=tok,
                body={
                    "product_sku": "pack_regular_45",
                    "idempotency_key": f"load-{ts}-{i}-{k}",
                },
            )
            if st_p not in (200, 201):
                break
        users.append((uid, tok))
    print(f"Provisioned {len(users)} synthetic load-test users.")

    created_tables = []
    workers = []
    try:
        for target_tables in stages:
            while len(created_tables) < target_tables:
                idx = len(created_tables)
                _, host_tok = users[idx % len(users)]
                st, t_body, _ = http_req(
                    args.base_url, "POST", "/v1/tables/standalone", token=host_tok,
                    body={
                        "name": f"LoadTable-{idx}", "variant": "nlh", "max_seats": 6,
                        "small_blind": 10, "big_blind": 20, "min_buyin": 200, "max_buyin": 2000,
                        "action_clock_ms": 30000,
                    },
                )
                if st not in (200, 201):
                    print(f"Table launch stopped at {idx}: HTTP {st} {t_body}")
                    break
                tid = str(t_body["table_id"])
                created_tables.append((tid, host_tok))
                for s in range(args.players_per_table):
                    _, p_tok = users[(idx * args.players_per_table + s) % len(users)]
                    http_req(args.base_url, "POST", f"/v1/tables/{tid}/seat", token=p_tok, body={"seat": s, "buyin": 1000})
                    w = WsWorker(host, port, use_tls, tid, p_tok, idx * 10 + s + 1)
                    w.start()
                    workers.append(w)
                http_req(args.base_url, "POST", f"/v1/tables/{tid}/start-hand", token=host_tok, body={})

            time.sleep(3)
            active_ws = sum(1 for w in workers if w.connected)
            err_ws = [w.error for w in workers if w.error]
            st_r, _, ready_ms = http_req(args.base_url, "GET", "/readyz")
            print(f"\n=== STAGE {len(created_tables)} TABLES ({active_ws}/{len(workers)} live WS) ===")
            print(f"/readyz: HTTP {st_r} ({ready_ms:.1f}ms), WS errors: {len(err_ws)} {err_ws[:2]}")
            if args.fly_app:
                print("VM:", measure_fly_vm(args.fly_app))
    finally:
        for w in workers:
            w.stop_event.set()
        for tid, tok in created_tables:
            http_req(args.base_url, "DELETE", f"/v1/tables/{tid}", token=tok)
        time.sleep(2)
        if args.fly_app:
            print("\n=== POST-CLEANUP VM ===")
            print("VM:", measure_fly_vm(args.fly_app))


if __name__ == "__main__":
    main()
