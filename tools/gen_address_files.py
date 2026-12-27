#!/usr/bin/env python3
"""Generate every CVE-2008-0166 candidate key/address for the listed Bitcoin
client versions, using the call histories derived from the tagged sources.

Artifacts, per canonical version class and architecture:

  addresses/<cls>_<arch>.txt      address<TAB>pid=..<TAB>key=..<TAB>form=..
  addresses/keys_<cls>_<arch>.csv one row per (pid,key): private key, WIFs,
                                  the three addresses, and the exact RAND_*
                                  call accounting *before* that key was drawn.

Versions that share an identical call path are emitted once, under the
canonical class (0.3.24/0.5.1, 0.6.3/0.8.6, 0.9.1/0.9.4/0.10.0); the CSV
`version` column lists the aliases.
"""
import argparse
import os
import sys
import time
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import debian_rng as d
from scan import addrs_for


CLASSES = ["0.2.0", "0.3.8", "0.3.24", "0.6.3", "0.9.1"]
ALIASES = {
    "0.3.24": ["0.5.1"],
    "0.6.3": ["0.8.6"],
    "0.9.1": ["0.9.4", "0.10.0"],
}
FORMS = {"U": "UPKH", "C": "CPKH", "S": "CSH"}

HEADER = (
    "version,arch,pid,key_index,privkey_hex,wif_uncompressed,wif_compressed,"
    "address_upkh,address_cpkh,address_csh,rand_add_calls_before_key,"
    "rand_add_bytes_before_key,rand_bytes_calls_before_key,"
    "rand_bytes_bytes_before_key,calls_since_previous_key,"
    "setup_sequence,gen_sequence,key_primitive"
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
        return "K"          # EC_KEY_generate_key (implicit RAND_add(time_t))
    if op == -4:
        return "Kd"         # 0.9.x CKey::MakeNewKey (no implicit time add)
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


def wif(priv, compressed):
    payload = b"\x80" + priv.to_bytes(32, "big") + (b"\x01" if compressed else b"")
    return d.b58check(payload)


def worker(task):
    cls, arch_name, lo, hi, key_start, n_keys, forms, txt_path, csv_path = task
    arch = d.LE32 if arch_name == "le32" else d.LE64
    setup, gen = d.REAL_PROGRAMS["src:" + cls]
    versions = ";".join([cls] + ALIASES.get(cls, []))
    if cls == "0.2.0":
        setup_s = "A8;A8"
        gen_s = "K | A8;A8;A8;K | A8;K"
        primitive = "EC_KEY_generate_key"
    else:
        setup_s, gen_s, primitive = seqstr(setup), seqstr(gen), key_primitive(gen)
    ops = d.program_ops("src:" + cls, n_keys)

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
                    if idx < key_start:
                        pending = []
                        idx += 1
                        continue
                    st = rng.key_stats
                    since = ";".join(pending) or "-"
                    pending = []
                    forms_addrs = dict(addrs_for(priv, forms))
                    cf.write(
                        f"{versions},{arch_name},{pid},{idx},"
                        f"{priv:064x},{wif(priv, False)},{wif(priv, True)},"
                        f"{forms_addrs['UPKH']},{forms_addrs['CPKH']},"
                        f"{forms_addrs['CSH']},"
                        f"{st['add_calls']},{st['add_bytes']},"
                        f"{st['bytes_calls']},{st['bytes_bytes']},"
                        f"{since},{setup_s},{gen_s},{primitive}\n"
                    )
                    names = [FORMS[f] for f in forms]
                    for i, (form, addr) in enumerate(forms_addrs.items()):
                        tf.write(f"{addr}\tpid={pid}\tkey={idx}\tform={names[i]}\n")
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
    ap.add_argument("--forms", default="UCS")
    ap.add_argument("--pids", default="1-32767")
    ap.add_argument("--chunk", type=int, default=500)
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--outdir", default="addresses")
    args = ap.parse_args()
    if sorted(args.forms) != sorted(FORMS):
        ap.error("--forms must be a permutation of UCS (all three columns are written)")
    lo, hi = map(int, args.pids.split("-"))
    os.makedirs(args.outdir, exist_ok=True)
    shard_dir = os.path.join(args.outdir, f".shards-{int(time.time())}")
    os.makedirs(shard_dir, exist_ok=True)

    for arch in args.archs.split(","):
        for cls in CLASSES:
            txt_final = os.path.join(args.outdir, f"{cls}_{arch}.txt")
            csv_final = os.path.join(args.outdir, f"keys_{cls}_{arch}.csv")
            tasks = []
            for p in range(lo, hi + 1, args.chunk):
                shard = f"{cls}_{arch}_{p:05d}"
                tasks.append((cls, arch, p, min(p + args.chunk - 1, hi),
                              args.key_start, args.keys, args.forms,
                              os.path.join(shard_dir, shard + ".txt"),
                              os.path.join(shard_dir, shard + ".csv")))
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
