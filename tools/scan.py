#!/usr/bin/env python3
"""Generate Debian-bug candidate addresses and look them up on-chain."""
import argparse, json, os, sys, time, urllib.request, urllib.error
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import debian_rng as d
from cryptography.hazmat.primitives.asymmetric import ec

CONTROL = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"   # genesis coinbase, must be found

def privkeys_for(arch, pid, history, n_keys):
    if history.startswith("src:"):
        ops = d.program_ops(history, n_keys)
    else:
        setup, gen = d.PROGRAMS[history]
        ops = list(setup) + list(gen) * n_keys
    rng = d.BrokenRAND(arch); rng.pid = pid
    out = []
    for op in ops:
        if op == -1: out.append(rng.ec_key_privkey())
        elif op == -4: out.append(rng.privkey_direct())
        elif op == -3: rng.add(8, 0.0)
        elif op == -2: rng.bytes(32)
        elif op > 0:
            for _ in range(op): rng.bytes(8)
        else: raise ValueError(op)
    return out

def addrs_for(priv, forms):
    pn = ec.derive_private_key(priv, ec.SECP256K1()).public_key().public_numbers()
    x = pn.x.to_bytes(32, "big"); par = pn.y & 1
    res = []
    if "U" in forms:
        y = pn.y.to_bytes(32, "big")
        res.append(("UPKH", d.b58check(b"\x00" + d.hash160(b"\x04" + x + y))))
    if "C" in forms:
        comp = bytes([2 + par]) + x
        res.append(("CPKH", d.b58check(b"\x00" + d.hash160(comp))))
    if "S" in forms:
        comp = bytes([2 + par]) + x
        res.append(("CSH", d.b58check(b"\x05" + d.hash160(b"\x00\x14" + d.hash160(comp)))))
    return res

def worker(task):
    arch_name, history, pid_start, pid_end, n_keys, forms = task
    arch = d.LE32 if arch_name == "le32" else d.LE64
    rows = []
    for pid in range(pid_start, pid_end + 1):
        for idx, priv in enumerate(privkeys_for(arch, pid, history, n_keys)):
            for form, addr in addrs_for(priv, forms):
                rows.append((addr, f"{arch_name}|{history}|{pid}|{idx}|{form}"))
    return rows

def lookup(addrs, retries=6):
    url = "https://blockchain.info/balance?active=" + "|".join(addrs)
    delay = 1.0
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "research/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            if attempt == retries - 1:
                print(f"\nlookup failed after {retries}: {e!r}", file=sys.stderr)
                return None
            time.sleep(delay); delay = min(delay * 2, 30)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archs", default="le32,le64")
    ap.add_argument("--histories", default="src:0.2.0,src:0.3.24,src:0.6.3,src:0.9.4")
    ap.add_argument("--pids", default="1-32767")
    ap.add_argument("--keys", type=int, default=1)
    ap.add_argument("--forms", default="UC")
    ap.add_argument("--chunk", type=int, default=500)
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--hits", default="hits.txt")
    args = ap.parse_args()
    lo, hi = map(int, args.pids.split("-"))
    tasks = [(a, h, p, min(p + args.chunk - 1, hi), args.keys, args.forms)
             for a in args.archs.split(",") for h in args.histories.split(",")
             for p in range(lo, hi + 1, args.chunk)]
    print(f"{len(tasks)} tasks, {len(tasks)*args.chunk} pids-worth", flush=True)
    t0 = time.time(); checked = 0; buf = []
    control_done = False
    hits = open(args.hits, "a")
    with Pool(args.procs) as pool:
        for rows in pool.imap_unordered(worker, tasks, chunksize=1):
            buf.extend(rows)
            while len(buf) >= args.batch:
                chunk, buf = buf[:args.batch], buf[args.batch:]
                addrs = [a for a, _ in chunk] + ([] if control_done else [CONTROL])
                data = lookup(addrs)
                if data is None:
                    continue
                if not control_done:
                    print("positive control:", CONTROL, data.get(CONTROL), flush=True)
                    control_done = True
                checked += len(chunk)
                for addr, meta in chunk:
                    info = data.get(addr)
                    if info and (info.get("n_tx", 0) > 0 or info.get("total_received", 0) > 0):
                        line = f"{addr}\t{meta}\t{info}"
                        print("HIT", line, flush=True)
                        hits.write(line + "\n"); hits.flush()
                if checked % 20000 < args.batch:
                    rate = checked / (time.time() - t0)
                    print(f"checked {checked} ({rate:.0f}/s)", flush=True)
    if buf:
        data = lookup([a for a, _ in buf] + [CONTROL])
        if data is not None:
            checked += len(buf)
            for addr, meta in buf:
                info = data.get(addr)
                if info and (info.get("n_tx", 0) > 0 or info.get("total_received", 0) > 0):
                    line = f"{addr}\t{meta}\t{info}"
                    print("HIT", line, flush=True); hits.write(line + "\n")
    hits.close()
    print(f"done: {checked} addresses checked in {time.time()-t0:.0f}s", flush=True)

if __name__ == "__main__":
    main()
