# Debian OpenSSL PRNG (CVE-2008-0166) and Bitcoin wallets

Updated 2026-12-20. Host: x86_64 Linux, OpenSSL 3.6.4, gcc 13.

## TL;DR

* The broken ("Debian") PRNG reproduces exactly and is deterministic given a
  PID. The patched OpenSSL 0.9.8c builds and the independent Python model
  agree byte-for-byte (21/21 self-check vectors, 570/570 random cross-checks,
  full internal-state dumps).
* The earlier per-version call table was wrong: it omitted the static `CInit`
  constructor's `RAND_add(8)` (present in every build) and, for 0.2.0, the
  `RAND_add(8)` performed by every `CDB::Close()`. The upstream thc tool's
  0.3.24/0.6.3 A8 counts happened to be right; its 0.9.x table used a bogus
  1800x `RAND_bytes(8)` burst and the wrong key primitive.
* Corrected sequences are below. The fixed C tool and the Python model agree
  on 900 keys (9 versions x 2 architectures x 5 PIDs x 10 keys), and the
  generated CSV/TXT artifacts match both.
* Full sweep: 9 versions x 2 architectures x 32,767 PIDs x 10 keys x 3 address
  forms = **9,830,100 addresses checked, 0 hits, 0 unchecked**.
* Timeline remains the main reason to expect zero: Debian fixed the bug on
  2008-05-13; Bitcoin 0.2.0 shipped 2009-12-14.

## 1. PRNG verification

Built `openssl-0.9.8c` with `make-OpenSSL-0-9-8c-vulnerable-again.diff` twice:

* `src/openssl-0.9.8c-vuln`   - `linux-x86_64` (le64)
* `src/openssl-0.9.8c-vuln32` - `linux-generic32 -m32` (le32)

`libcrypto.a` builds on both. `tools/debian_rng.py` is a line-by-line
transcription of `crypto/rand/md_rand.c`, `crypto/bn/bn_rand.c` and
`crypto/ec/ec_key.c`. It models the SHA-1 pool, `STATE_SIZE=1023`, 10-byte
output quanta, `md_count` packing with `sizeof(long)` and native endianness,
the Debian bug (caller entropy and generated output are never mixed back),
`RAND_poll()`, the 52 dummy `RAND_add(20)` stirs, `bnrand()`'s
`RAND_add(sizeof(time_t))`, and both key primitives.

Validation: 21/21 embedded vectors, 570/570 binary-vs-model cross-checks, and
full internal state (pool, md, counters, indices) match, including the
`state_index == 1023` boundary.

The le32 build reproduces the README sample for PID 31342 exactly:
`1f9zW98RUdaNUvpQCiFeWRz6Ns5GGTsyh`.

## 2. Corrected call histories

Notation: `A8` = `RAND_add(NULL, 8, 0)`, `B32` = `RAND_bytes(32)`,
`K` = `EC_KEY_generate_key()` (implicit `RAND_add(sizeof(time_t))` then
`RAND_bytes(32)` and range check), `Kd` = 0.9.x `CKey::MakeNewKey()`
(`RAND_bytes(32)` + range check, no time add).

Fresh wallet, Linux, default keypool, undisrupted startup:

| Version | setup (once) | per-key | source basis |
| --- | --- | --- | --- |
| 0.2.0 | A8, A8 | K (special interleave) | `CInit` + wallet-DB load/close; `CDB::Close()` also seeds |
| 0.3.8 | A8 | A8, K | `CInit`; `LoadWallet` + `GenerateNewKey` each seed; no keypool |
| 0.3.24 / 0.5.1 | A8, A8 | A8, K | `CInit`; `CWallet::LoadWallet`; `CKeyStore::GenerateNewKey` |
| 0.6.3 / 0.8.6 | B32, A8, A8 | A8, K | global `CAddrMan` ctor; `CInit`; `init.cpp fFirstRun`; `CWallet::GenerateNewKey` |
| 0.9.1 / 0.9.4 / 0.10.0 | B32, A8, A8 | A8, Kd | same, but `CKey::MakeNewKey` draws 32 bytes directly |

Why the `CInit` seed matters: `instance_of_cinit` is defined in `util.cpp` in
every version and its constructor calls `RandAddSeed()` -> `RAND_add(8)`
before `main()`. From 0.3.8 onward, Linux's `RandAddSeedPerfmon()` also calls
`RandAddSeed()` on every invocation; the 10-minute throttle only gates the
Windows perfmon block. `0.2.0` is the exception: its `RandAddSeedPerfmon()`
does nothing on Linux, but every `CDB` temporary's destructor calls
`CDB::Close()`, which calls `RandAddSeed()`.

0.2.0's first keys are therefore:

```
key 0: A8 (CInit), A8 (wallet DB load/close), K
key 1: A8 (AddKey), A8 (SetAddressBookName), A8 (WriteDefaultKey), K
key 2: A8 (AddKey), K
...
```

The wallet-DB closes happen inside `LoadWallet`/`AddKey`/`SetAddressBookName`/
`WriteDefaultKey` (`db.h`, `db.cpp`, `main.cpp`). This is deterministic for an
idle offline client; later runtime DB activity can add more A8s.

Concrete first-key values (PID 31337, le32):

| version | UPKH |
| --- | --- |
| 0.2.0 | `14PyRbVyDNPyZiSHNEB1RNmzivHVETGaMw` |
| 0.3.8 | `14PyRbVyDNPyZiSHNEB1RNmzivHVETGaMw` |
| 0.3.24 / 0.5.1 | `1FkLYqPpfKPAR6EZh2RC6sDwTUA6Axb1XQ` |
| 0.6.3 / 0.8.6 | `1DfRUtpkCM8HC1JtdqX8cwGekDzhjrgMkU` |
| 0.9.1 / 0.9.4 / 0.10.0 | `1H6NpaxQorDnHCu4rxEoKeRT3YSaTZpPXK` |

The first two agree because both paths perform exactly two A8s before key 0.

Errata: the 2026-12-19 version of this file claimed the upstream tool had one
extra A8 and that a "source-derived" table without it was right. That was
backwards for 0.3.24/0.6.3 (the tool's totals were right; the model omitted
`CInit`), and it missed 0.2.0's CDB closes entirely. The earlier 524,272- and
982,810-address sweeps are superseded by the sweep in section 5.

## 3. Tool fixes

`thc-btc-rng-bruteforce.c` now has:

* the corrected `setup`/`gen` table above,
* a `-4` opcode for 0.9.x `CKey::MakeNewKey` (direct `RAND_bytes(32)`),
* a `special` branch for 0.2.0's CDB-close interleaving.

Rebuilt both architectures. Validation: for all 9 versions, le32 and le64,
PIDs {1, 2, 12345, 31337, 32767}, keys 0..9, the C output matches the Python
model and the CSV artifacts exactly: **900/900 keys, 0 mismatches**.

## 4. Artifacts

`tools/gen_address_files.py` writes, per canonical version class and
architecture:

* `addresses/<version>_<arch>.txt` - one address per line with
  `pid=`, `key=`, `form=` metadata.
* `addresses/keys_<version>_<arch>.csv` - one row per (PID, key) with
  private key, both WIFs, all three addresses, cumulative RAND call counts
  before the key, the exact calls since the previous key, and the version
  templates.

Files are emitted once per unique call profile: 0.3.24=0.5.1, 0.6.3=0.8.6,
0.9.1=0.9.4=0.10.0 (5 files per architecture, no duplicate files).

Counts:

* 10 unique address files x 983,010 lines = **9,830,100 addresses**
* 10 unique CSV files x 327,670 rows = **3,276,700 keys**
* each key row has UPKH (uncompressed P2PKH), CPKH (compressed P2PKH) and
  CSH (P2SH-P2WPKH)

See `addresses/README.txt` for the column definitions.

## 5. On-chain sweep

Method: public Electrum servers, `blockchain.scripthash.get_history`, with
requests pipelined in waves of 2,000 over persistent sockets. Each address is
converted to its scriptPubKey scripthash (P2PKH or P2SH). A non-empty history
means the address appeared on chain (received or spent). This covers spent
addresses, unlike a UTXO-only check.

Positive control: the genesis P2PKH address scripthash
(`8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161`)
returns a non-zero confirmed balance and, in a direct check, 67,987 history
entries. It is queried before every file; any failure causes the file to be
retried rather than marked done.

Result: **9,830,100 addresses checked, 0 hits, 0 unchecked**, all 10 files
marked done (`addresses/scan_done_electrum.txt`). `addresses/hits.txt` and
`addresses/unchecked.txt` are empty.

Independent spot check: 12 random candidates from the artifacts were queried
on mempool.space Esplora; all returned `funded_txo_count: 0`.

Note on blockchain.info: the first attempt used
`https://blockchain.info/balance?active=...`. After the earlier scans the
provider returned Cloudflare `HTTP 429` with `Retry-After: 3511` seconds even
for a single address, so the sweep moved to Electrum. The abandoned Esplora
worker's partial `unchecked` list is preserved in
`addresses/prev_run/unchecked_esplora_partial.log`; every address in it was
re-checked by the clean Fulcrum pass.

## 6. Limitations

* **P2PK outputs are not covered.** Address lookups only see P2PKH/P2SH
  scripts. Early solo-mining outputs paid to a raw public key; a vulnerable
  key used that way would be invisible here. Checking P2PK scripthashes is a
  possible follow-up.
* **0.2.0 and 0.3.8 had no keypool.** Their keys 1..9 were created on demand,
  not at startup. 0.3.8's `ProcessMessage` calls `RandAddSeedPerfmon()` on
  every network message, so later keys depend on the message count and are
  not enumerable from source alone. The rows for those versions are the
  undisturbed/offline generation path; key 0 is the startup-deterministic one.
* **Static initialization order.** The 0.6.3+ sets assume the `CAddrMan`
  global (net/addrman object) is constructed before `CInit` (util object),
  matching the object order in the tagged makefiles. A build with the reverse
  order would swap the leading B32 and A8.
* Only keypool indexes 0..9 of the default 100-key pool are covered.
* le32 and le64 are covered; big-endian 32-bit (PowerPC/SPARC) is not.
* GUI mouse-move seeding (`RAND_add` of coordinates in old wx builds) and any
  other runtime RNG use are not modelled.
* Electrum servers are third-party. The control guards against silent service
  failure, not deliberate omission.
* The Debian bug was fixed 2008-05-13; Bitcoin 0.2.0 shipped 2009-12-14.
  Only systems that kept an unpatched libssl for another 1.5+ years are in
  scope.

## 7. Reproduce

```
# patched OpenSSL (le64); the le32 build uses ./Configure linux-generic32 -m32
cd src/openssl-0.9.8c-vuln && make -C crypto

gcc -O2 -o thc-btc-rng-bf thc-btc-rng-bruteforce.c \
    -I src/openssl-0.9.8c-vuln/include src/openssl-0.9.8c-vuln/libcrypto.a \
    -ldl -lpthread
gcc -m32 -O2 -o thc-btc-rng-bf32 thc-btc-rng-bruteforce.c \
    -I src/openssl-0.9.8c-vuln32/include src/openssl-0.9.8c-vuln32/libcrypto.a \
    -ldl -lpthread

./thc-btc-rng-bf32 -v 2 -p 31337-31337 -n 10   # 0.3.24 le32
python3 tools/selfcheck.py
python3 tools/gen_address_files.py --pids 1-32767 \
    --archs le32,le64 --keys 10 --forms UCS --outdir addresses
python3 tools/check_electrum.py --dir addresses
```


## 2026-12-20 addendum: P2PK and extended sweeps

Early coinbase outputs pay raw public keys. Those were checked separately by
script hash (`sha256(scriptPubKey)[::-1]`), with the genesis coinbase P2PK
script as a positive control (19 transactions on both Electrum servers).

- P2PK, keys 0-9: 6,553,400 script hashes, 0 hits, 0 unchecked.
- P2PKH/P2SH, keys 10-19: 9,830,100 addresses, 0 hits, 0 unchecked.
- P2PK, keys 10-19: 6,553,400 script hashes, 0 hits, 0 unchecked.
- 0.3.8 on-demand variants (keys 1-9, 0-128 extra RAND_add(8) calls):
  11,796,120 script hashes/addresses, separate state files.

All five datasets were re-checked on a second, independent server
(44,563,120 unique lookups total): 0 hits, 0 unchecked. No wallet generated by
the broken Debian PRNG appears anywhere in the covered ranges.
