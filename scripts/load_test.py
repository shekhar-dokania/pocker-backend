#!/usr/bin/env python3
"""Reusable multi-stage WebSocket + table load test for AceKicker / Club Poker."""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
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


def pb_parse(buf: bytes) -> dict[int, list[tuple[int, int | bytes]]]:
    fields: dict[int, list[tuple[int, int | bytes]]] = {}
    i, n = 0, len(buf)
    while i < n:
        tag = 0
        shift = 0
        while i < n:
            b = buf[i]; i += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fno, wt = tag >> 3, tag & 0x7
        if wt == 0:
            val = 0
            shift = 0
            while i < n:
                b = buf[i]; i += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fields.setdefault(fno, []).append((wt, val))
        elif wt == 2:
            ln = 0
            shift = 0
            while i < n:
                b = buf[i]; i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fields.setdefault(fno, []).append((wt, buf[i : i + ln]))
            i += ln
        elif wt == 5:
            fields.setdefault(fno, []).append((wt, buf[i : i + 4]))
            i += 4
        elif wt == 1:
            fields.setdefault(fno, []).append((wt, buf[i : i + 8]))
            i += 8
        else:
            break
    return fields


def pb_first_int(fields: dict, fno: int) -> int | None:
    vals = fields.get(fno)
    if not vals:
        return None
    wt, v = vals[0]
    return v if wt == 0 and isinstance(v, int) else None


def pb_first_bytes(fields: dict, fno: int) -> bytes | None:
    vals = fields.get(fno)
    if not vals:
        return None
    wt, v = vals[0]
    return v if wt == 2 and isinstance(v, bytes) else None


def encode_join_or_resume(msg_id: int, table_id: str, jwt: str) -> bytes:
    join = (
        pb_str(1, table_id)
        + pb_str(2, jwt)
        + pb_varint(3, 0)
        + pb_varint(4, 1)
        + pb_varint(5, 1)
    )
    return pb_varint(1, msg_id) + varint((2 << 3) | 2) + varint(len(join)) + join


def encode_player_action(msg_id: int, hand_id: int, turn_token: int, action_kind: int, amount: int = 0) -> bytes:
    act = (
        pb_varint(1, hand_id)
        + pb_varint(2, turn_token)
        + pb_varint(3, action_kind)
        + pb_varint(4, amount)
    )
    return pb_varint(1, msg_id) + varint((3 << 3) | 2) + varint(len(act)) + act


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
    def __init__(self, host: str, port: int, use_tls: bool, table_id: str, jwt: str, msg_id: int, seat: int = -1, simulate_play: bool = True):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.table_id = table_id
        self.jwt = jwt
        self.msg_id = msg_id
        self.seat = seat
        self.simulate_play = simulate_play
        self.stop_event = threading.Event()
        self.connected = False
        self.error = None
        self.sock = None
        self.hand_id = 0
        self.turn_token = 0
        self.acting_seat = None
        self.actions_sent = 0
        self._attempt_idx = 0
        self._awaiting_ack_msg = None
        self._last_turn_key = None

    def _maybe_act(self):
        if not self.simulate_play or self.seat < 0 or self.sock is None:
            return
        if self.acting_seat != self.seat or self.hand_id <= 0:
            return
        turn_key = (self.hand_id, self.turn_token, self.acting_seat, self._attempt_idx)
        if turn_key == self._last_turn_key:
            return
        kinds = (2, 1, 0)  # Call -> Check -> Fold
        if self._attempt_idx >= len(kinds):
            return
        self._last_turn_key = turn_key
        self.msg_id += 1
        self._awaiting_ack_msg = self.msg_id
        frame = encode_player_action(self.msg_id, self.hand_id, self.turn_token, kinds[self._attempt_idx], 0)
        ws_send_frame(self.sock, 0x2, frame)
        self.actions_sent += 1

    def _handle_server_frame(self, data: bytes):
        env = pb_parse(data)
        snap_b = pb_first_bytes(env, 3)
        if snap_b is not None:
            snap = pb_parse(snap_b)
            self.hand_id = pb_first_int(snap, 8) or 0
            self.acting_seat = pb_first_int(snap, 11)
            self.turn_token = pb_first_int(snap, 12) or 0
            self._attempt_idx = 0
            self._maybe_act()
            return
        delta_b = pb_first_bytes(env, 4)
        if delta_b is not None:
            delta = pb_parse(delta_b)
            hid = pb_first_int(delta, 1)
            if hid is not None:
                self.hand_id = hid
            act_b = pb_first_bytes(delta, 2)
            if act_b is not None:
                act = pb_parse(act_b)
                self.acting_seat = pb_first_int(act, 6)
                self._attempt_idx = 0
                self._maybe_act()
                return
            deal_b = pb_first_bytes(delta, 3)
            if deal_b is not None:
                deal = pb_parse(deal_b)
                self.acting_seat = pb_first_int(deal, 6)
                tok = pb_first_int(deal, 8)
                if tok is not None:
                    self.turn_token = tok
                self._attempt_idx = 0
                self._maybe_act()
                return
        ack_b = pb_first_bytes(env, 5)
        if ack_b is not None:
            ack = pb_parse(ack_b)
            cid = pb_first_int(ack, 1)
            accepted = pb_first_int(ack, 4) or 0
            if cid == self._awaiting_ack_msg and accepted == 0:
                self._attempt_idx += 1
                self._maybe_act()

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
                    if opcode == 0x2:
                        self._handle_server_frame(data)
                    elif opcode == 0x9:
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


def sample_server_metrics(base_url: str) -> dict[str, str]:
    url = base_url.rstrip("/") + "/metrics"
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=10) as resp:
            text = resp.read().decode("utf-8", errors="replace")
    except Exception:
        return {}
    out = {}
    hands_total = 0
    for line in text.splitlines():
        if line.startswith("poker_hands_completed_total"):
            try:
                hands_total += int(float(line.rsplit(" ", 1)[-1]))
            except Exception:
                pass
        elif line.startswith("poker_tables_active "):
            out["tables_active"] = line.rsplit(" ", 1)[-1]
        elif line.startswith("poker_ws_connections "):
            out["ws_conns"] = line.rsplit(" ", 1)[-1]
        elif line.startswith('poker_wal_flush_ms{quantile="0.95"}'):
            out["wal_p95_ms"] = f"{float(line.rsplit(' ', 1)[-1]):.2f}"
        elif line.startswith('poker_action_latency_ms{quantile="0.95"}'):
            out["act_p95_ms"] = f"{float(line.rsplit(' ', 1)[-1]):.3f}"
    out["hands_completed"] = str(hands_total)
    return out


def main():
    parser = argparse.ArgumentParser(description="Run a multi-stage poker-server WebSocket load ramp.")
    parser.add_argument("--base-url", default="https://staging-api.acekicker.app", help="Target server HTTP base URL")
    parser.add_argument("--fly-app", default="club-poker-sandbox", help="Fly app name for VM RSS sampling (empty to skip)")
    parser.add_argument("--stages", default="5,15,30", help="Comma-separated concurrent table counts per stage")
    parser.add_argument("--players-per-table", type=int, default=4, help="Seated players & WS connections per table (2..9)")
    parser.add_argument("--users", type=int, default=12, help="Synthetic dev users to provision")
    parser.add_argument("--workers", type=int, default=8, help="Parallel table-provisioning workers")
    parser.add_argument("--hold-secs", type=float, default=5.0, help="Seconds to let hands play at each stage")
    parser.add_argument("--no-simulate-play", action="store_true", help="Disable active Call/Check/Fold hand simulation")
    args = parser.parse_args()
    simulate_play = not args.no_simulate_play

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
    user_locks = []
    ts = int(time.time())
    for i in range(args.users):
        phone = f"+1415999{ts % 10000:04d}{i:02d}"
        st, body, _ = http_req(
            args.base_url, "POST", "/v1/auth/dev",
            body={"phone": phone, "display_name": f"LoadBot{i}"}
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
        users.append({"uid": uid, "tok": tok, "phone": phone, "name": f"LoadBot{i}"})
        user_locks.append(threading.Lock())
    print(f"Provisioned {len(users)} synthetic load-test users (simulate_play={simulate_play}).")

    def refresh_user(u_idx: int) -> str:
        with user_locks[u_idx]:
            u = users[u_idx]
            st_a, b_a, _ = http_req(
                args.base_url, "POST", "/v1/auth/dev",
                body={"phone": u["phone"], "display_name": u["name"]}
            )
            if st_a == 200 and "access_token" in b_a:
                u["tok"] = b_a["access_token"]
            return u["tok"]

    def req_with_refresh(u_idx: int, method: str, path: str, body: dict | None = None):
        tok = users[u_idx]["tok"]
        st_r, b_r, ms_r = http_req(args.base_url, method, path, token=tok, body=body)
        if st_r == 401:
            tok = refresh_user(u_idx)
            st_r, b_r, ms_r = http_req(args.base_url, method, path, token=tok, body=body)
        return st_r, b_r, ms_r

    created_tables = []
    workers = []
    state_lock = threading.Lock()

    def launch_one(idx: int):
        host_u_idx = idx % len(users)
        st_t, t_body, _ = req_with_refresh(
            host_u_idx, "POST", "/v1/tables/standalone",
            body={
                "name": f"LoadTable-{idx}", "variant": "nlh", "max_seats": 6,
                "small_blind": 10, "big_blind": 20, "min_buyin": 200, "max_buyin": 2000,
                "action_clock_ms": 30000,
            },
        )
        if st_t not in (200, 201):
            return idx, st_t, t_body
        tid = str(t_body["table_id"])
        local_workers = []
        for s in range(args.players_per_table):
            p_u_idx = (idx * args.players_per_table + s) % len(users)
            req_with_refresh(p_u_idx, "POST", f"/v1/tables/{tid}/seat", body={"seat": s, "buyin": 1000})
            w = WsWorker(host, port, use_tls, tid, users[p_u_idx]["tok"], idx * 10 + s + 1, seat=s, simulate_play=simulate_play)
            w.start()
            local_workers.append(w)
        req_with_refresh(host_u_idx, "POST", f"/v1/tables/{tid}/start-hand", body={})
        with state_lock:
            created_tables.append((tid, host_u_idx))
            workers.extend(local_workers)
        return idx, 200, tid

    try:
        for target_tables in stages:
            start_idx = len(created_tables)
            if start_idx < target_tables:
                with ThreadPoolExecutor(max_workers=args.workers) as pool:
                    futs = [pool.submit(launch_one, idx) for idx in range(start_idx, target_tables)]
                    for fut in as_completed(futs):
                        idx, st_l, info = fut.result()
                        if st_l not in (200, 201):
                            print(f"Table launch stopped at {idx}: HTTP {st_l} {info}")

            time.sleep(args.hold_secs)
            active_ws = sum(1 for w in workers if w.connected)
            err_ws = [w.error for w in workers if w.error]
            actions_sent = sum(w.actions_sent for w in workers)
            st_r, _, ready_ms = http_req(args.base_url, "GET", "/readyz")
            srv_m = sample_server_metrics(args.base_url)
            print(f"\n=== STAGE {len(created_tables)} TABLES ({active_ws}/{len(workers)} live WS, actions_sent={actions_sent}) ===")
            print(f"/readyz: HTTP {st_r} ({ready_ms:.1f}ms), WS errors: {len(err_ws)} {err_ws[:2]}")
            if srv_m:
                print("Metrics:", srv_m)
            if args.fly_app:
                print("VM:", measure_fly_vm(args.fly_app))
    finally:
        for w in workers:
            w.stop_event.set()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for tid, host_u_idx in created_tables:
                pool.submit(req_with_refresh, host_u_idx, "DELETE", f"/v1/tables/{tid}")
        time.sleep(2)
        if args.fly_app:
            print("\n=== POST-CLEANUP VM ===")
            print("VM:", measure_fly_vm(args.fly_app))


if __name__ == "__main__":
    main()
