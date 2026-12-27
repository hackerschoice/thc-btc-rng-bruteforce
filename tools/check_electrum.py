#!/usr/bin/env python3
"""Check generated candidate addresses against public Electrum servers.

Each address is converted to its scriptPubKey scripthash and queried with
blockchain.scripthash.get_history. A non-empty history means the address has
appeared on chain (received or spent). Requests are pipelined in waves over a
persistent socket, which is far faster than per-address HTTP.

Resumable at file granularity via addresses/scan_done_electrum.txt.
"""
import argparse
import json
import os
import queue
import socket
import ssl
import sys
import threading
import time

ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SKIP = {"hits.txt", "unchecked.txt", "scan_done.txt", "scan_done_electrum.txt",
        "README.txt"}
CONTROL_ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"   # has P2PKH history
DEFAULT_SERVERS = [
    "electrum.bitaroo.net:50001",
    "electrum.jochen-hoenicke.de:50001",
    "electrum.blockstream.info:50001",
    "electrum.bitaroo.net:50001",
]


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + ALPH.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def scripthash(addr):
    p = b58decode(addr)
    h, ver = p[1:21], p[0]
    if ver == 0:
        script = b"\x76\xa9\x14" + h + b"\x88\xac"      # P2PKH
    elif ver == 5:
        script = b"\xa9\x14" + h + b"\x87"              # P2SH
    else:
        raise ValueError(f"unexpected version byte {ver}")
    import hashlib
    return hashlib.sha256(script).digest()[::-1].hex()


def to_scripthash(token):
    t = token.strip().lower()
    if len(t) == 64 and all(c in "0123456789abcdef" for c in t):
        return t
    return scripthash(token)


class Electrum:
    def __init__(self, spec):
        host, port = spec.rsplit(":", 1)
        self.host, self.port, self.spec = host, int(port), spec
        self.sock = None
        self.f = None
        self.next_id = 1
        self.lock = threading.Lock()

    def connect(self):
        self.close()
        s = socket.create_connection((self.host, self.port), timeout=15)
        s.settimeout(120)
        self.sock, self.f = s, s.makefile("rwb")
        self._call({"jsonrpc": "2.0", "id": 0, "method": "server.version",
                    "params": ["cve-2008-0166-research", "1.4"]})

    def close(self):
        try:
            if self.f:
                self.f.close()
        except Exception:
            pass
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.sock = self.f = None

    def _send(self, obj):
        self.f.write((json.dumps(obj) + "\n").encode())

    def _recv(self):
        line = self.f.readline()
        if not line:
            raise ConnectionError("server closed connection")
        return json.loads(line)

    def _call(self, obj):
        self._send(obj)
        self.f.flush()
        return self._recv()

    def balance_control(self):
        try:
            if not self.sock:
                self.connect()
            r = self._call({"jsonrpc": "2.0", "id": 0,
                            "method": "blockchain.scripthash.get_balance",
                            "params": [scripthash(CONTROL_ADDR)]})
            return r.get("result", {}).get("confirmed", 0) > 0
        except Exception as e:
            print(f"[{self.spec}] control error: {e!r}", file=sys.stderr, flush=True)
            return False

    def history_wave(self, shs, depth=0):
        """Return a list aligned with shs: list of history arrays, or None."""
        try:
            if not self.sock:
                self.connect()
            base = self.next_id
            self.next_id += len(shs)
            for i, sh in enumerate(shs):
                self._send({"jsonrpc": "2.0", "id": base + i,
                            "method": "blockchain.scripthash.get_history",
                            "params": [sh]})
            self.f.flush()
            out = [None] * len(shs)
            for _ in shs:
                r = self._recv()
                idx = r.get("id", 0) - base
                if 0 <= idx < len(out):
                    out[idx] = r
            return out
        except Exception:
            self.close()
            if len(shs) == 1 or depth >= 3:
                return [None] * len(shs)
            time.sleep(1)
            mid = len(shs) // 2
            return (self.history_wave(shs[:mid], depth + 1) +
                    self.history_wave(shs[mid:], depth + 1))


def worker(spec, files, args, lock, out):
    conn = Electrum(spec)
    while True:
        try:
            path = files.get_nowait()
        except queue.Empty:
            break
        name = os.path.basename(path)
        if not conn.sock:
            try:
                conn.connect()
            except Exception as e:
                print(f"[{spec}] connect failed: {e!r}; requeueing {name}",
                      file=sys.stderr, flush=True)
                files.put(path)
                time.sleep(10)
                continue
        if not conn.balance_control():
            print(f"[{spec}] control failed before {name}; requeueing", flush=True)
            files.put(path)
            time.sleep(10)
            continue
        t0 = time.time()
        n = hits = unchecked = 0
        wave = []
        with open(path, encoding="utf-8") as fh:
            def flush():
                nonlocal hits, unchecked
                if not wave:
                    return
                results = conn.history_wave([w[1] for w in wave])
                for (addr, _, meta), r in zip(wave, results):
                    if r is None or "error" in r:
                        with lock:
                            out["unchecked"].write(f"{addr}\t{meta}\n")
                        unchecked += 1
                        continue
                    hist = r.get("result")
                    if hist:
                        line = (f"{addr}\t{meta}\ttxs={len(hist)}"
                                f"\tfirst={hist[0].get('tx_hash', '')}"
                                f"\tlast={hist[-1].get('tx_hash', '')}")
                        with lock:
                            out["hits"].write(line + "\n")
                            out["hits"].flush()
                        print("HIT", line, flush=True)
                        hits += 1
                wave.clear()
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if not parts[0]:
                    continue
                wave.append((parts[0], to_scripthash(parts[0]),
                             "\t".join(parts[1:])))
                n += 1
                if len(wave) >= args.wave:
                    flush()
            flush()
        dt = time.time() - t0
        with lock:
            if unchecked == 0:
                out["done"].write(name + "\n")
                out["done"].flush()
            out["unchecked"].flush()
        print(f"[{spec}] {name}: {n} addrs in {dt:.0f}s ({n/dt:.0f}/s), "
              f"hits={hits}, unchecked={unchecked}", flush=True)
    conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="addresses")
    ap.add_argument("--servers", default=",".join(DEFAULT_SERVERS))
    ap.add_argument("--wave", type=int, default=2000)
    ap.add_argument("--hits", default="addresses/hits.txt")
    ap.add_argument("--unchecked", default="addresses/unchecked.txt")
    ap.add_argument("--done", default="addresses/scan_done_electrum.txt")
    args = ap.parse_args()

    done = set()
    if os.path.exists(args.done):
        with open(args.done) as f:
            done = {line.strip() for line in f if line.strip()}
    groups = {}
    for name in sorted(os.listdir(args.dir)):
        if not name.endswith(".txt") or name in SKIP:
            continue
        path = os.path.join(args.dir, name)
        ino = os.stat(path).st_ino
        groups.setdefault(ino, []).append(name)
    canonical = {"0.2.0", "0.3.8", "0.3.24", "0.6.3", "0.9.1"}
    files = []
    for names in groups.values():
        if any(n in done for n in names):
            continue
        rep = next((n for n in names if n.split("_")[0] in canonical), names[0])
        files.append(os.path.join(args.dir, rep))
    files.sort()
    print(f"todo files: {[os.path.basename(p) for p in files]}", flush=True)
    if not files:
        print("nothing to do", flush=True)
        return

    q = queue.Queue()
    for p in files:
        q.put(p)
    lock = threading.Lock()
    out = {"hits": open(args.hits, "a"), "unchecked": open(args.unchecked, "a"),
           "done": open(args.done, "a")}
    servers = [s for s in args.servers.split(",") if s]
    threads = [threading.Thread(target=worker, args=(s, q, args, lock, out))
               for s in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for fh in out.values():
        fh.close()
    print("scan complete", flush=True)


if __name__ == "__main__":
    main()
