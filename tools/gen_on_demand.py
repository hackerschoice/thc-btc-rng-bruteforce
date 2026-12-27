#!/usr/bin/env python3
"""Bounded enumeration of Bitcoin 0.3.8 on-demand keys (no keypool).

0.3.8 created keys 1..9 only when needed, after arbitrary network activity.
Each P2P message runs RandAddSeedPerfmon() -> RAND_add(8). This tool inserts
N extra A8 calls before key k, assuming keys 0..k-1 followed the plain path,
and emits N in a documented bounded set.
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

HEADER = (
    "version,arch,pid,key_index,extra_a8_before_key,privkey_hex,"
    "wif_uncompressed,address_upkh,pubkey_uncompressed,script_p2pk_u,"
    "scripthash_p2pk_u,setup_sequence,gen_sequence,key_primitive"
)
SETUP = [-3]
GEN = [-3, -1]


def snap(rng):
    return (bytes(rng.state), rng.state_num, rng.state_index, rng.md,
            list(rng.md_count), rng.entropy, rng.initialized, rng.stirred_pool)


def restore(arch, s, pid):
    rng = d.BrokenRAND(arch)
    rng.state = bytearray(s[0])
    rng.state_num, rng.state_index = s[1], s[2]
    rng.md = s[3]
    rng.md_count = list(s[4])
    rng.entropy, rng.initialized, rng.stirred_pool = s[5], s[6], s[7]
    rng.pid = pid
    return rng


def emit(arch, pid, key_index, extra, priv):
    pn = ec.derive_private_key(priv, ec.SECP256K1()).public_key().public_numbers()
    x = pn.x.to_bytes(32, "big")
    y = pn.y.to_bytes(32, "big")
    par = pn.y & 1
    pub_u = b"\x04" + x + y
    script_u = b"\x41" + pub_u + b"\xac"
    addr = d.b58check(b"\x00" + d.hash160(pub_u))
    wif = d.b58check(b"\x80" + priv.to_bytes(32, "big"))
    return (f"0.3.8,{arch},{pid},{key_index},{extra},{priv:064x},{wif},{addr},"
            f"{pub_u.hex()},{script_u.hex()},"
            f"{hashlib.sha256(script_u).digest()[::-1].hex()},"
            f"A8,A8;K,EC_KEY_generate_key")


def worker(task):
    arch_name, lo, hi, key_lo, key_hi, extras, txt_path, csv_path = task
    arch = d.LE32 if arch_name == "le32" else d.LE64
    with open(txt_path, "w", buffering=1 << 20) as tf, \
            open(csv_path, "w", buffering=1 << 20) as cf:
        for pid in range(lo, hi + 1):
            rng = d.BrokenRAND(arch)
            rng.pid = pid
            for op in SETUP:
                rng.add(8, 0.0)
            for key_index in range(0, key_hi + 1):
                if key_index >= key_lo:
                    base = snap(rng)
                    cursor = restore(arch, base, pid)
                    done = 0
                    for extra in extras:
                        while done < extra:
                            cursor.add(8, 0.0)
                            done += 1
                        probe = restore(arch, snap(cursor), pid)
                        probe.add(8, 0.0)
                        priv = probe.ec_key_privkey()
                        row = emit(arch_name, pid, key_index, extra, priv)
                        cf.write(row + "\n")
                        parts = row.split(",")
                        tf.write(f"{parts[10]}\tpid={pid}\tkey={key_index}"
                                 f"\tform=P2PK_U\textra={extra}\n")
                        tf.write(f"{parts[7]}\tpid={pid}\tkey={key_index}"
                                 f"\tform=UPKH\textra={extra}\n")
                for op in GEN:
                    rng.add(8, 0.0) if op == -3 else rng.ec_key_privkey()
    return txt_path, csv_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archs", default="le32,le64")
    ap.add_argument("--keys", default="1-9")
    ap.add_argument("--extras", default="0,1,2,4,8,16,32,64,96,128")
    ap.add_argument("--pids", default="1-32767")
    ap.add_argument("--chunk", type=int, default=250)
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--outdir", default="addresses/on_demand_0_3_8")
    args = ap.parse_args()
    lo, hi = map(int, args.pids.split("-"))
    key_lo, key_hi = map(int, args.keys.split("-"))
    extras = sorted({int(x) for x in args.extras.split(",")})
    os.makedirs(args.outdir, exist_ok=True)
    shard_dir = os.path.join(args.outdir, f".shards-{int(time.time())}")
    os.makedirs(shard_dir, exist_ok=True)

    for arch in args.archs.split(","):
        txt_final = os.path.join(args.outdir, f"ondemand_0.3.8_{arch}.txt")
        csv_final = os.path.join(args.outdir, f"ondemand_keys_0.3.8_{arch}.csv")
        tasks = []
        for p in range(lo, hi + 1, args.chunk):
            stem = f"0.3.8_{arch}_{p:05d}"
            tasks.append((arch, p, min(p + args.chunk - 1, hi), key_lo, key_hi,
                          extras, os.path.join(shard_dir, stem + ".txt"),
                          os.path.join(shard_dir, stem + ".csv")))
        print(f"0.3.8 {arch}: {len(tasks)} chunks -> {txt_final}", flush=True)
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
        print(f"  done in {time.time()-t0:.0f}s: {os.path.getsize(txt_final)} bytes",
              flush=True)
    try:
        os.rmdir(shard_dir)
    except OSError:
        pass


if __name__ == "__main__":
    main()
