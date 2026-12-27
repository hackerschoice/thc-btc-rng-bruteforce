#!/usr/bin/env python3
"""Re-query lines recorded in an --unchecked file and fold results back.

Input lines are "<token>\t<meta>". Tokens may be Base58 addresses or 64-hex
scripthashes. Resolved lines are removed from the unchecked file; hits are
appended to the hits file.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_electrum import Electrum, to_scripthash


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--unchecked", required=True)
    ap.add_argument("--hits", required=True)
    ap.add_argument("--server", default="electrum.jochen-hoenicke.de:50001")
    ap.add_argument("--wave", type=int, default=200)
    ap.add_argument("--sleep", type=float, default=0.1)
    args = ap.parse_args()

    rows = []
    with open(args.unchecked) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if parts and parts[0]:
                rows.append((parts[0], "\t".join(parts[1:])))
    if not rows:
        print("nothing to retry")
        return
    e = Electrum(args.server)
    e.connect()
    still, hits = [], 0
    with open(args.hits, "a") as hf:
        for i in range(0, len(rows), args.wave):
            batch = rows[i:i + args.wave]
            res = e.history_wave([to_scripthash(t) for t, _ in batch])
            for (tok, meta), r in zip(batch, res):
                if r is None or "error" in r:
                    still.append((tok, meta))
                elif r.get("result"):
                    hist = r["result"]
                    line = (f"{tok}\t{meta}\ttxs={len(hist)}"
                            f"\tfirst={hist[0].get('tx_hash', '')}"
                            f"\tlast={hist[-1].get('tx_hash', '')}")
                    hf.write(line + "\n")
                    hf.flush()
                    print("HIT", line, flush=True)
                    hits += 1
            if args.sleep:
                time.sleep(args.sleep)
    e.close()
    with open(args.unchecked, "w") as f:
        for tok, meta in still:
            f.write(f"{tok}\t{meta}\n")
    print(f"retried {len(rows)}: hits={hits}, still_unchecked={len(still)}")


if __name__ == "__main__":
    main()
