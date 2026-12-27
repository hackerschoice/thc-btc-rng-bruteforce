#!/usr/bin/env python3
"""Check every generated candidate address against blockchain.info.

Bulk endpoint: https://blockchain.info/balance?active=a|b|...
An address counts as used if n_tx > 0 or total_received > 0.

Resumable at file granularity: completed files are recorded in
addresses/scan_done.txt and skipped on restart. Identical files (hardlinked
version aliases) are checked once. A genesis-coinbase address is looked up as
a positive control at the start of every file and periodically afterwards.
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

CONTROL = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
SKIP = {"hits.txt", "unchecked.txt", "scan_done.txt", "README.txt"}


def lookup_batch(addrs, retries=6):
    url = "https://blockchain.info/balance?active=" + "|".join(addrs)
    delay = 1.0
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "research/1.0"})
            with urllib.request.urlopen(req, timeout=90) as r:
                data = json.loads(r.read().decode())
            if isinstance(data, dict):
                return data
            raise ValueError(f"unexpected response type {type(data)!r}")
        except Exception as e:
            if attempt == retries - 1:
                print(f"\nlookup failed after {retries}: {e!r}", file=sys.stderr, flush=True)
                break
            time.sleep(delay)
            delay = min(delay * 2, 30)
    if len(addrs) > 1:
        mid = len(addrs) // 2
        a = lookup_batch(addrs[:mid], retries)
        b = lookup_batch(addrs[mid:], retries)
        if a is None or b is None:
            return None
        a.update(b)
        return a
    return None


def lookup(addrs, retries=6):
    data = lookup_batch(addrs, retries)
    if data is not None and len(data) < len(addrs) and len(addrs) > 1:
        mid = len(addrs) // 2
        a = lookup(addrs[:mid], retries)
        b = lookup(addrs[mid:], retries)
        if a is None or b is None:
            return None
        a.update(b)
        return a
    return data


def iter_batches(path, size):
    buf = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if not parts[0]:
                continue
            buf.append((parts[0], "\t".join(parts[1:])))
            if len(buf) >= size:
                yield buf
                buf = []
    if buf:
        yield buf


def candidate_files(directory):
    files, seen = [], set()
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".txt") or name in SKIP:
            continue
        path = os.path.join(directory, name)
        ino = os.stat(path).st_ino
        if ino in seen:
            continue
        seen.add(ino)
        files.append(path)
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="addresses")
    ap.add_argument("--batch", type=int, default=300)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--pending", type=int, default=32)
    ap.add_argument("--hits", default="addresses/hits.txt")
    ap.add_argument("--unchecked", default="addresses/unchecked.txt")
    ap.add_argument("--done", default="addresses/scan_done.txt")
    args = ap.parse_args()

    done = set()
    if os.path.exists(args.done):
        with open(args.done) as f:
            done = {line.strip() for line in f if line.strip()}
    files = candidate_files(args.dir)
    todo = [p for p in files if os.path.basename(p) not in done]
    print(f"unique files: {len(files)}, already done: {len(files)-len(todo)}, todo: {len(todo)}",
          flush=True)
    for p in files:
        mark = "done" if os.path.basename(p) in done else "TODO"
        print(f"  [{mark}] {os.path.basename(p)}", flush=True)

    hits = open(args.hits, "a")
    unchecked = open(args.unchecked, "a")
    done_fh = open(args.done, "a")
    checked = 0
    t0 = time.time()
    control_checks = 0
    control_failures = 0
    failed = 0

    def process(b, data):
        nonlocal checked, control_checks, control_failures, failed
        if data is None:
            failed += len(b)
            for a, meta in b:
                unchecked.write(f"{a}\t{meta}\n")
            unchecked.flush()
            return
        checked += len(b)
        if CONTROL in data:
            control_checks += 1
            if data[CONTROL].get("n_tx", 0) <= 0:
                control_failures += 1
                print("CONTROL FAILURE: genesis address returned n_tx=0", flush=True)
        for a, meta in b:
            info = data.get(a)
            if info and (info.get("n_tx", 0) > 0 or info.get("total_received", 0) > 0):
                line = f"{a}\t{meta}\t{json.dumps(info, sort_keys=True)}"
                print("HIT", line, flush=True)
                hits.write(line + "\n")
                hits.flush()

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for path in todo:
            name = os.path.basename(path)
            fstart = time.time()
            fchecked = 0
            failed = 0
            pending = {}
            first = True
            nbatch = 0
            for batch in iter_batches(path, args.batch):
                nbatch += 1
                queried = batch
                if first or nbatch % 100 == 0:
                    queried = batch + [(CONTROL, "positive-control")]
                    first = False
                while len(pending) >= args.pending:
                    finished, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for fut in finished:
                        b = pending.pop(fut)
                        process(b, fut.result())
                pending[ex.submit(lookup, [a for a, _ in queried])] = batch
                fchecked += len(batch)
            while pending:
                finished, _ = wait(pending, return_when=FIRST_COMPLETED)
                for fut in finished:
                    b = pending.pop(fut)
                    process(b, fut.result())
            elapsed = time.time() - fstart
            rate = fchecked / elapsed if elapsed else 0
            print(f"file done {name}: {fchecked} addrs in {elapsed:.0f}s ({rate:.0f}/s); "
                  f"total checked {checked}", flush=True)
            if failed:
                print(f"  WARNING: {failed} addresses in {name} were unchecked; "
                      f"file not marked done", flush=True)
            else:
                done_fh.write(name + "\n")
                done_fh.flush()

    # final positive-control sanity check
    data = lookup([CONTROL])
    control_checks += 1
    ok = data is not None and data.get(CONTROL, {}).get("n_tx", 0) > 0
    if not ok:
        control_failures += 1
    print(f"positive control {'OK' if ok else 'FAILED'}: {CONTROL} "
          f"({control_checks} checks, {control_failures} failures)", flush=True)
    hits.close()
    unchecked.close()
    done_fh.close()
    print(f"done: {checked} addresses checked in {time.time()-t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
