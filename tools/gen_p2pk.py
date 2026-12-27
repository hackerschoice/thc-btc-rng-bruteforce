#!/usr/bin/env python3
"""Generate P2PK (pay-to-pubkey) script hashes for CVE-2008-0166 candidates.

Early coinbase outputs pay a raw public key; those are invisible to
P2PKH/P2SH lookups and must be queried by script hash.

Uncompressed script: 0x41 0x04 <x32> <y32> 0xac
Compressed script:   0x21 <0x02|0x03> <x32> 0xac
scripthash = sha256(script)[::-1] (Electrum convention).
"""
import argparse
import hashlib
import os
import sys
import time
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import debian_rng as d
from cryptography.hazmat.primitives.asymmetric import ec

CLASSES = ["0.2.0", "0.3.8", "0.3.24", "0.6.3", "0.9.1"]
ALIASES = {
    "0.3.24": ["0.5.1"],
    "0.6.3": ["0.8.6"],
    "0.9.1": ["0.9.4", "0.10.0"],
}

HEADER = (
    "version,arch,pid,key_index,privkey_hex,pubkey_uncompressed,"
    "pubkey_compressed,script_p2pk_u,script_p2pk_c,scripthash_p2pk_u,"
    "scripthash_p2pk_c,rand_add_calls_before_key,rand_add_bytes_before_key,"
    "rand_bytes_calls_before_key,rand_bytes_bytes_before_key,"
    "calls_since_previous_key,setup_sequence,gen_sequence,key_primitive"
)


def apply_op(rng, op):
    if op == -2:
        rng.bytes(32)
    elif op == -3:
        rng.add(8, 0.0)
    elif op > 0:
        for _ in range(op):
            rng.bytes(8)
    else:
        raise ValueError(op)


def opname(op):
    if op == -1:
        return "K"
    if op == -4:
        return "Kd"
    if op == -2:
        return "B32"
    if op == -3:
        return "A8"
    if op > 0:
        return f"B8x{op}"
    raise ValueError(op)


def seqstr(seq):
    return ";".join(opname(o) for o in seq) if seq else "-"


def key_primitive(gen):
    if -1 in gen:
        return "EC_KEY_generate_key"
    if -4 in gen:
        return "CKey_MakeNewKey"
    return "unknown"


def scripts_for(priv):
    pn = ec.derive_private_key(priv, ec.SECP256K1()).public_key().public_numbers()
    x = pn.x.to_bytes(32, "big")
    y = pn.y.to_bytes(32, "big")
    par = pn.y & 1
    u = b"\x41\x04" + x + y + b"\xac"
    c = b"\x21" + bytes([2 + par]) + x + b"\xac"
    return x + y, bytes([2 + par]) + x, u, c


def sh(script):
    return hashlib.sha256(script).digest()[::-1].hex()


def worker(task):
    cls, arch_name, lo, hi, key_start, key_stop, txt_path, csv_path = task
    arch = d.LE32 if arch_name == "le32" else d.LE64
    setup, gen = d.REAL_PROGRAMS["src:" + cls]
    versions = ";".join([cls] + ALIASES.get(cls, []))
    if cls == "0.2.0":
        setup_s = "A8;A8"
        gen_s = "K | A8;A8;A8;K | A8;K"
        primitive = "EC_KEY_generate_key"
    else:
        setup_s, gen_s, primitive = seqstr(setup), seqstr(gen), key_primitive(gen)
    ops = d.program_ops("src:" + cls, key_stop)

    with open(txt_path, "w", buffering=1 << 20) as tf, \
            open(csv_path, "w", buffering=1 << 20) as cf:
        for pid in range(lo, hi + 1):
            rng = d.BrokenRAND(arch)
            rng.pid = pid
            idx = 0
            pending = []
            for op in ops:
                if op in (-1, -4):
                    priv = (rng.ec_key_privkey() if op == -1
                            else rng.privkey_direct())
                    if idx >= key_start:
                        st = rng.key_stats
                        since = ";".join(pending) or "-"
                        pending = []
                        pub_u, pub_c, su, sc = scripts_for(priv)
                        hu, hc = sh(su), sh(sc)
                        cf.write(
                            f"{versions},{arch_name},{pid},{idx},"
                            f"{priv:064x},{pub_u.hex()},{pub_c.hex()},"
                            f"{su.hex()},{sc.hex()},{hu},{hc},"
                            f"{st['add_calls']},{st['add_bytes']},"
                            f"{st['bytes_calls']},{st['bytes_bytes']},"
                            f"{since},{setup_s},{gen_s},{primitive}\n"
                        )
                        tf.write(f"{hu}\tpid={pid}\tkey={idx}\tform=P2PK_U\n")
                        tf.write(f"{hc}\tpid={pid}\tkey={idx}\tform=P2PK_C\n")
                    else:
                        pending = []
                    idx += 1
                else:
                    pending.append(opname(op))
                    apply_op(rng, op)
    return txt_path, csv_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archs", default="le32,le64")
    ap.add_argument("--keys", type=int, default=10)
    ap.add_argument("--key-start", type=int, default=0)
    ap.add_argument("--pids", default="1-32767")
    ap.add_argument("--chunk", type=int, default=500)
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--outdir", default="addresses/p2pk")
    args = ap.parse_args()
    lo, hi = map(int, args.pids.split("-"))
    key_stop = args.keys
    os.makedirs(args.outdir, exist_ok=True)
    shard_dir = os.path.join(args.outdir, f".shards-{int(time.time())}")
    os.makedirs(shard_dir, exist_ok=True)

    for arch in args.archs.split(","):
        for cls in CLASSES:
            txt_final = os.path.join(args.outdir, f"p2pk_{cls}_{arch}.txt")
            csv_final = os.path.join(args.outdir, f"p2pk_keys_{cls}_{arch}.csv")
            tasks = []
            for p in range(lo, hi + 1, args.chunk):
                stem = f"{cls}_{arch}_{p:05d}"
                tasks.append((cls, arch, p, min(p + args.chunk - 1, hi),
                              args.key_start, key_stop,
                              os.path.join(shard_dir, stem + ".txt"),
                              os.path.join(shard_dir, stem + ".csv")))
            print(f"{cls} {arch}: {len(tasks)} chunks -> {txt_final}", flush=True)
            t0 = time.time()
            with Pool(args.procs) as pool:
                results = pool.map(worker, tasks, chunksize=1)
            for out_path, idx in ((txt_final, 0), (csv_final, 1)):
                with open(out_path, "wb") as out:
                    if idx == 1:
                        out.write((HEADER + "\n").encode())
                    for result in results:
                        with open(result[idx], "rb") as shard:
                            while True:
                                b = shard.read(1 << 20)
                                if not b:
                                    break
                                out.write(b)
                        os.remove(result[idx])
            print(f"  done in {time.time()-t0:.0f}s: {os.path.getsize(txt_final)} "
                  f"bytes txt, {os.path.getsize(csv_final)} bytes csv", flush=True)
    try:
        os.rmdir(shard_dir)
    except OSError:
        pass


if __name__ == "__main__":
    main()
