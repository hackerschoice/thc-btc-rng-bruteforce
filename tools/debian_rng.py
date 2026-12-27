"""Independent model of the patched OpenSSL 0.9.8c (CVE-2008-0166) PRNG.

Transcribed from crypto/rand/md_rand.c, crypto/bn/bn_rand.c and
crypto/ec/ec_key.c of openssl-0.9.8c after applying the THC
make-OpenSSL-0-9-8c-vulnerable-again.diff patch.

The Debian bug is modelled by *not* hashing the caller-supplied entropy
buffer in ssleay_rand_add() and by not mixing generated output back into
the pool in ssleay_rand_bytes().  Every other state transition is kept.
The only remaining input is the PID injected at the first RAND_bytes()
call, which is why the output is a pure function of PID + architecture.
"""
from __future__ import annotations

import hashlib
import struct

STATE_SIZE = 1023
MD_DIGEST_LENGTH = 20          # SHA-1
ENTROPY_NEEDED = 32
HALF = MD_DIGEST_LENGTH // 2   # 10


class Arch:
    def __init__(self, name: str, long_size: int, pid_size: int,
                 time_size: int, endian: str):
        self.name = name
        self.long_size = long_size
        self.pid_size = pid_size
        self.time_size = time_size
        self.endian = endian

    @property
    def long_fmt(self) -> str:
        return {2: "h", 4: "i", 8: "q"}[self.long_size]

    def pack_longs(self, values) -> bytes:
        return b"".join(struct.pack(self.endian + self.long_fmt, v)
                        for v in values)

    def pack_pid(self, pid: int) -> bytes:
        if self.pid_size == 4:
            return struct.pack(self.endian + "i", pid)
        return struct.pack(self.endian + "q", pid)


LE32 = Arch("le32", long_size=4, pid_size=4, time_size=4, endian="<")
LE64 = Arch("le64", long_size=8, pid_size=4, time_size=8, endian="<")
BE32 = Arch("be32", long_size=4, pid_size=4, time_size=4, endian=">")


def sha1(*chunks: bytes) -> bytes:
    h = hashlib.sha1()
    for chunk in chunks:
        h.update(chunk)
    return h.digest()


class BrokenRAND:
    def __init__(self, arch: Arch):
        self.arch = arch
        self.reset()
        self.pid = 0

    def reset(self) -> None:
        self.state = bytearray(STATE_SIZE + MD_DIGEST_LENGTH)
        self.state_num = 0
        self.state_index = 0
        self.md = bytes(MD_DIGEST_LENGTH)
        self.md_count = [0, 0]
        self.entropy = 0.0
        self.initialized = 0
        self.stirred_pool = 0
        self.stats = {"add_calls": 0, "add_bytes": 0,
                      "bytes_calls": 0, "bytes_bytes": 0}
        self.key_stats = None
        self.capture_key_stats = False

    # ssleay_rand_add(); the caller buffer is deliberately ignored.
    def add(self, num: int, add: float) -> None:
        self.stats["add_calls"] += 1
        self.stats["add_bytes"] += num
        st_idx = self.state_index
        md_c = list(self.md_count)
        local_md = self.md
        self.state_index += num
        if self.state_index >= STATE_SIZE:
            self.state_index %= STATE_SIZE
            self.state_num = STATE_SIZE
        elif self.state_num < STATE_SIZE and self.state_index > self.state_num:
            self.state_num = self.state_index
        self.md_count[1] += num // MD_DIGEST_LENGTH + (1 if num % MD_DIGEST_LENGTH else 0)

        for i in range(0, num, MD_DIGEST_LENGTH):
            j = min(num - i, MD_DIGEST_LENGTH)
            k = (st_idx + j) - STATE_SIZE
            if k > 0:
                chunk = bytes(self.state[st_idx:st_idx + j - k]) + bytes(self.state[0:k])
            else:
                chunk = bytes(self.state[st_idx:st_idx + j])
            local_md = sha1(local_md, chunk, self.arch.pack_longs(md_c))
            md_c[1] += 1
            for n in range(j):
                self.state[st_idx] ^= local_md[n]
                st_idx += 1
                if st_idx >= STATE_SIZE:
                    st_idx = 0

        self.md = bytes(a ^ b for a, b in zip(self.md, local_md))
        if self.entropy < ENTROPY_NEEDED:
            self.entropy += add

    # RAND_poll() as compiled on Linux (crypto/rand/rand_unix.c).
    # /dev/urandom yields a full 32-byte read; its contents are ignored by
    # the vulnerable buffer handling, only the lengths matter.
    def poll(self) -> None:
        self.add(ENTROPY_NEEDED, float(ENTROPY_NEEDED))
        for _ in range(3):
            self.add(self.arch.long_size, 0.0)

    # ssleay_rand_bytes()
    def bytes(self, num: int) -> bytes:
        if num <= 0:
            return b""
        out = bytearray()
        num_ceil = (1 + (num - 1) // HALF) * HALF
        if not self.initialized:
            self.poll()
            self.initialized = 1
        do_stir_pool = not self.stirred_pool
        ok = self.entropy >= ENTROPY_NEEDED
        if not ok:
            self.entropy = max(0.0, self.entropy - num)
        if do_stir_pool:
            n = STATE_SIZE
            while n > 0:
                self.add(MD_DIGEST_LENGTH, 0.0)
                n -= MD_DIGEST_LENGTH
            if ok:
                self.stirred_pool = 1

        # Snapshot the call accounting right before the bytes that produce
        # key material are drawn (poll/stir adds above are included).
        if self.capture_key_stats:
            self.key_stats = dict(self.stats)
            self.capture_key_stats = False
        self.stats["bytes_calls"] += 1
        self.stats["bytes_bytes"] += num

        st_idx = self.state_index
        st_num = self.state_num
        md_c = list(self.md_count)
        local_md = self.md
        self.state_index += num_ceil
        if self.state_index > self.state_num:
            self.state_index %= self.state_num
        self.md_count[0] += 1

        remaining = num
        pid = self.pid
        while remaining > 0:
            j = HALF if remaining >= HALF else remaining
            remaining -= j
            parts = []
            if pid:
                parts.append(self.arch.pack_pid(pid))
                pid = 0
            parts.append(local_md)
            parts.append(self.arch.pack_longs(md_c))
            k = (st_idx + HALF) - st_num
            if k > 0:
                parts.append(bytes(self.state[st_idx:st_idx + HALF - k]))
                parts.append(bytes(self.state[0:k]))
            else:
                parts.append(bytes(self.state[st_idx:st_idx + HALF]))
            local_md = sha1(*parts)
            for i in range(HALF):
                self.state[st_idx] ^= local_md[i]
                st_idx += 1
                if st_idx >= st_num:
                    st_idx = 0
                if i < j:
                    out.append(local_md[i + HALF])

        self.md = sha1(self.arch.pack_longs(md_c), local_md, self.md)
        if not ok:
            raise RuntimeError("PRNG_NOT_SEEDED")
        return bytes(out)

    def rand_add_call(self) -> None:
        """RAND_add(NULL, 8, add) as used by the Bitcoin call histories."""
        self.add(8, 0.0)

    def rand_bytes_call(self, num: int) -> bytes:
        return self.bytes(num)

    # EC_KEY_generate_key() -> BN_rand_range(256-bit) -> bnrand()
    def ec_key_privkey(self) -> int:
        self.add(self.arch.time_size, 0.0)          # time(&tim); RAND_add(...)
        self.capture_key_stats = True
        while True:
            raw = self.bytes(32)                     # RAND_bytes(buf, 32)
            cand = int.from_bytes(raw, "big")
            if 1 <= cand < SECP256K1_N:              # BN_rand_range + BN_is_zero
                return cand


    # CKey::MakeNewKey() in Bitcoin 0.9.x: RAND_bytes(vch,32) + Check()
    def privkey_direct(self) -> int:
        self.capture_key_stats = True
        while True:
            raw = self.bytes(32)
            cand = int.from_bytes(raw, "big")
            if 1 <= cand <= SECP256K1_N - 1:
                return cand


SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _inv(a: int, m: int) -> int:
    return pow(a, m - 2, m)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % SECP256K1_P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0]) * _inv(2 * p[1], SECP256K1_P) % SECP256K1_P
    else:
        lam = (q[1] - p[1]) * _inv(q[0] - p[0], SECP256K1_P) % SECP256K1_P
    x = (lam * lam - p[0] - q[0]) % SECP256K1_P
    y = (lam * (p[0] - x) - p[1]) % SECP256K1_P
    return (x, y)


def _mul(k: int, p=SECP256K1_G):
    result = None
    addend = p
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58check(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    data = payload + checksum
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def addresses_for_privkey(priv: int) -> dict[str, str]:
    x, y = _mul(priv)
    uncompressed = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    compressed = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    p2pkh_u = b58check(b"\x00" + hash160(uncompressed))
    p2pkh_c = b58check(b"\x00" + hash160(compressed))
    redeem = b"\x00\x14" + hash160(compressed)
    p2sh = b58check(b"\x05" + hash160(redeem))
    return {"UPKH": p2pkh_u, "CPKH": p2pkh_c, "CSH": p2sh,
            "privkey": format(priv, "064x")}


# Program table from the upstream thc-btc-rng-bruteforce.c
#  -3: RAND_add(NULL, 8, 0), -2: RAND_bytes(32), -1: EC_KEY_generate_key,
#  n>0: n * RAND_bytes(8)
PROGRAMS = {
    "0.3.24":    ([-3, -3], [-3, -1]),
    "0.8.6-d":   ([-2, -3, -3], [-3, -1]),
    "0.8.6-qt":  ([-3, -2, -3], [-3, -1]),
    "0.9.1-d":   ([1800, -2, -3, -3], [-1]),
    "0.9.4-d":   ([-2, 1800, -3, -3], [-1]),
    "unknownA":  ([], [-1]),
    "unknownB":  ([], [-3, -1]),
    "unknownC":  ([-3], [-1]),
    "unknownD":  ([-3, -3], [-1]),
    "unknownE":  ([-3], [-3, -1]),
    "unknownF":  ([-3, -3, -3], [-3, -1]),
    "unknownG":  ([-3, -3, -3, -3], [-3, -1]),
    "unknownH":  ([-3, -3, -2], [-3, -1]),
    "unknownI":  ([-3, -3, -2, -3], [-3, -1]),
    "unknownJ":  ([-3, -3, -2, -3, -3], [-3, -1]),
    "unknownK":  ([-3, -2, -2, -3], [-3, -1]),
    "unknownA1": ([-2, -3, -3, -3], [-3, -1]),
    "unknownA2": ([-3, -2, -3, -3], [-3, -1]),
    "unknownA4": ([-3, -3, -3, -2], [-3, -1]),
    "unknownC1": ([-2, -3], [-3, -1]),
    "unknownC2": ([-3, -2], [-3, -1]),
    "unknownD0": ([-3, -3, -3, -3, -3], [-3, -1]),
    "unknownD1": ([-2, -3, -3, -3, -3], [-3, -1]),
    "unknownD2": ([-3, -2, -3, -3, -3], [-3, -1]),
    "unknownD4": ([-3, -3, -3, -2, -3], [-3, -1]),
    "unknownD5": ([-3, -3, -3, -3, -2], [-3, -1]),
    "unknownE0": ([-3], [-3, -1]),
    "unknownA0x": ([-3, -3, -3, -3], [-1]),
    "unknownA1x": ([-2, -3, -3, -3], [-1]),
    "unknownA2x": ([-3, -2, -3, -3], [-1]),
    "unknownA3x": ([-3, -3, -2, -3], [-1]),
    "unknownA4x": ([-3, -3, -3, -2], [-1]),
    "unknownB0x": ([-3, -3, -3], [-1]),
    "unknownB1x": ([-2, -3, -3], [-1]),
    "unknownB2x": ([-3, -2, -3], [-1]),
    "unknownB3x": ([-3, -3, -2], [-1]),
    "unknownC1x": ([-2, -3], [-1]),
    "unknownC2x": ([-3, -2], [-1]),
    "unknownD0x": ([-3, -3, -3, -3, -3], [-1]),
    "unknownD1x": ([-2, -3, -3, -3, -3], [-1]),
    "unknownD2x": ([-3, -2, -3, -3, -3], [-1]),
    "unknownD3x": ([-3, -3, -2, -3, -3], [-1]),
    "unknownD4x": ([-3, -3, -3, -2, -3], [-1]),
    "unknownD5x": ([-3, -3, -3, -3, -2], [-1]),
}


# Call histories derived directly from the tagged Bitcoin sources for a
# fresh wallet on Linux (daemon startup, default keypool, no encryption).
#
# Every build instantiates the static CInit ctor (util.cpp), which calls
# RandAddSeed() -> RAND_add(8) before main().  From 0.3.8 on, Linux's
# RandAddSeedPerfmon() also calls RandAddSeed() on every invocation (the
# 10-minute throttle only gates the Windows perfmon block).
#
#   0.2.0            CInit A8; wallet-DB load/close A8; K.  No keypool.
#                    Each CWalletDB temporary's CDB::Close() also does A8:
#                    after key 0 there are A8 (AddKey), A8 (WriteName),
#                    A8 (WriteDefaultKey); after each later key, A8 (AddKey).
#   0.3.8            CInit A8; LoadWallet A8 + K.  No keypool; each
#                    GenerateNewKey does A8 + K.
#   0.3.24 / 0.5.1   CInit A8; LoadWallet A8; keypool GenerateNewKey A8 + K.
#   0.6.3 / 0.8.6    global CAddrMan ctor B32 (net.o linked before util.o);
#                    CInit A8; init.cpp fFirstRun A8; GenerateNewKey A8 + K.
#   0.9.1 - 0.10.0   same, but CKey::MakeNewKey is RAND_bytes(32) with no
#                    implicit time() add (Kd).
REAL_PROGRAMS = {
    "src:0.2.0":  ([-3, -3],     [-1]),
    "src:0.3.8":  ([-3],         [-3, -1]),
    "src:0.3.24": ([-3, -3],     [-3, -1]),
    "src:0.5.1":  ([-3, -3],     [-3, -1]),
    "src:0.6.3":  ([-2, -3, -3], [-3, -1]),
    "src:0.8.6":  ([-2, -3, -3], [-3, -1]),
    "src:0.9.1":  ([-2, -3, -3], [-3, -4]),
    "src:0.9.4":  ([-2, -3, -3], [-3, -4]),
    "src:0.10.0": ([-2, -3, -3], [-3, -4]),
}


def program_ops(program: str, n_keys: int):
    """Flat opcode stream for n_keys, including 0.2.0's CDB-close interleave."""
    if program == "src:0.2.0":
        ops = [-3, -3, -1]                 # CInit A8, DB-load close A8, key 0
        if n_keys > 1:
            ops += [-3, -3, -3, -1]        # AddKey / WriteName / WriteDefaultKey
        ops += [-3, -1] * max(0, n_keys - 2)
        return ops
    setup, gen = REAL_PROGRAMS[program]
    return list(setup) + list(gen) * n_keys


def run_program(arch: Arch, pid: int, program: str, n_keys: int = 1):
    rng = BrokenRAND(arch)
    rng.pid = pid
    ops = (program_ops(program, n_keys) if program.startswith("src:")
           else list(PROGRAMS[program][0]) + list(PROGRAMS[program][1]) * n_keys)
    keys = []
    for op in ops:
        if op == -1:
            keys.append(addresses_for_privkey(rng.ec_key_privkey()))
        elif op == -4:
            keys.append(addresses_for_privkey(rng.privkey_direct()))
        elif op == -3:
            rng.rand_add_call()
        elif op == -2:
            rng.rand_bytes_call(32)
        elif op > 0:
            for _ in range(op):
                rng.rand_bytes_call(8)
        else:
            raise ValueError(op)
    return keys


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="le32", choices=["le32", "le64"])
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--program", default="0.3.24")
    ap.add_argument("-n", "--keys", type=int, default=1)
    args = ap.parse_args()
    arch = LE32 if args.arch == "le32" else LE64
    for i, k in enumerate(run_program(arch, args.pid, args.program, args.keys)):
        print(f"key {i:2d} priv {k['privkey']}")
        print(f"       UPKH {k['UPKH']}")
        print(f"       CPKH {k['CPKH']}")
        print(f"       CSH  {k['CSH']}")


if __name__ == "__main__":
    main()
