# BTC Debian-PRNG Treasure Hunt — Documentation

Goal: enumerate every Bitcoin key the Debian OpenSSL bug (CVE-2008-0166) could
have produced, query the historical chain for each candidate output script, and
publish keys plus provenance. This file is enough for a human or AI to re-run
everything from scratch.

## 1. Background

Debian's 2006 OpenSSL patch removed real entropy: the PRNG seed was effectively
the PID plus a few caller bytes. Output is deterministic given
(word size, PID, exact sequence of RAND_* calls). Bitcoin inherited this, so
keys generated on affected systems are reproducible.

Two complications drive the work:

1. The call sequence differs per Bitcoin release (static `CInit` seed, keypool,
   on-demand generation, and 0.9.x's `CKey::MakeNewKey`).
2. Early coinbase outputs pay a raw public key (P2PK). Those are invisible to
   P2PKH/P2SH lookups and must be queried by script hash.

## 2. Verified facts

- `tools/debian_rng.py` reproduces a patched OpenSSL 0.9.8c byte-for-byte for
  le32 and le64; embedded self-checks pass (21/21).
- `thc-btc-rng-bruteforce.c` (binaries `thc-btc-rng-bf`, `thc-btc-rng-bf32`)
  and the Python model agree 900/900 keys after the 2026-12-20 call-table fix.
- Validation vectors (pid 31337, le32, key 0, uncompressed P2PKH):
  - 0.2.0 / 0.3.8: `14PyRbVyDNPyZiSHNEB1RNmzivHVETGaMw`
  - 0.3.24:        `1FkLYqPpfKPAR6EZh2RC6sDwTUA6Axb1XQ`
  - 0.6.3:         `1DfRUtpkCM8HC1JtdqX8cwGekDzhjrgMkU`
  - 0.9.4:         `1H6NpaxQorDnHCu4rxEoKeRT3YSaTZpPXK`

## 3. Corrected call histories

`A8 = RAND_add(NULL,8,0)`, `B32 = RAND_bytes(32)`,
`K = EC_KEY_generate_key` (implicit time `A8` + `B32`),
`Kd = 0.9.x CKey::MakeNewKey` (`B32` only).

| Version | setup | per-key |
|---|---|---|
| 0.2.0 | A8, A8 | key0: K; key1: A8,A8,A8,K; key2+: A8,K |
| 0.3.8 | A8 | A8, K |
| 0.3.24 / 0.5.1 | A8, A8 | A8, K |
| 0.6.3 / 0.8.6 | B32, A8, A8 | A8, K |
| 0.9.1 / 0.9.4 / 0.10.0 | B32, A8, A8 | A8, Kd |

Sources: static `CInit` ctor seeds every build; `RandAddSeedPerfmon()` routes to
`RandAddSeed()` on Linux from 0.3.8+; 0.6.3+ `CAddrMan` ctor performs `B32` and
links before `util.o`; 0.9.1+ uses `CKey::MakeNewKey` (bare `B32`).

## 4. Repo map

| Path | Purpose |
|---|---|
| `tools/debian_rng.py` | PRNG model, `REAL_PROGRAMS`, `program_ops` |
| `tools/gen_address_files.py` | P2PKH/P2SH generator (txt + CSV provenance) |
| `tools/gen_p2pk.py` | P2PK script-hash generator (txt + CSV provenance) |
| `tools/gen_on_demand.py` | Bounded 0.3.8 on-demand key variants (extra A8 calls) |
| `tools/retry_unchecked.py` | Re-queries `--unchecked` entries and folds hits back |
| `tools/check_electrum.py` | Resumable Electrum scanner, accepts Base58 or 64-hex scripthash |
| `tools/scan.py` | `privkeys_for`, `addrs_for` helpers |
| `thc-btc-rng-bruteforce.c` | C brute-forcer, `progs[]` table |
| `addresses/` | Generated artifacts, `README.txt`, `SHA256SUMS` |
| `addresses/p2pk/` | P2PK candidates and CSV |
| `FINDINGS.md` | Analysis of the corrected call table |

## 5. Reproduce

```
python3 tools/gen_address_files.py --pids 1-32767 --archs le32,le64 \
    --keys 10 --forms UCS --outdir addresses

python3 tools/gen_p2pk.py --pids 1-32767 --archs le32,le64 \
    --keys 10 --key-start 0 --outdir addresses/p2pk

python3 tools/gen_on_demand.py --extras 0,1,2,4,8,16,32,64,96,128 \
    --outdir addresses/on_demand_0_3_8

python3 tools/check_electrum.py --dir addresses
python3 tools/check_electrum.py --dir addresses/p2pk \
    --done addresses/scan_done_p2pk.txt \
    --hits addresses/hits_p2pk.txt \
    --unchecked addresses/unchecked_p2pk.txt
```

Coverage: PIDs 1..32767 (PID 0 is the kernel; PID_MAX is never reached), keys
0..9 for P2PKH/P2SH, 5 unique call profiles covering 9 releases
(0.3.24=0.5.1, 0.6.3=0.8.6, 0.9.1=0.9.4=0.10.0), both word sizes. Files are
emitted once per profile; the CSV `version` column lists the aliases.

Address forms:

- UPKH: `OP_DUP OP_HASH160 <h160> OP_EQUALVERIFY OP_CHECKSIG`
- CPKH: same, compressed pubkey
- CSH:  `OP_HASH160 <h160> OP_EQUAL` (P2SH-P2WPKH)
- P2PK: `0x41 0x04 <x><y> 0xac` and `0x21 0x02|0x03 <x> 0xac`

## 6. Blockchain checking

No full node download. Query Electrum servers over TCP (`blockchain.scripthash.
get_history`), one JSON-RPC request per line, pipelined in waves. The servers
index all history including spent outputs, so a hit means "used at any time".

- scripthash = `sha256(scriptPubKey)[::-1]`
- Servers: `electrum.bitaroo.net:50001`, `electrum.jochen-hoenicke.de:50001`
  (Fulcrum, ~8k lookups/s each). `electrum.blockstream.info` stalls under bulk
  load; `blockchain.info` is Cloudflare-banned from this network.
- Positive control (must return history before trusting zeros): genesis
  coinbase P2PK script
  `4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de
  b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac`
  -> scripthash `740485f380ff6379d11ef6fe7d7cdd68aea7f8bd0d953d9fdf3531fb7d531833`
  (19 txs on both servers).

Resumability: completed files are appended to the `--done` list; hits are
flushed immediately; failures land in `--unchecked`.

## 7. Artifacts

`addresses/<ver>_<arch>.txt`: `address<TAB>pid=..<TAB>key=..<TAB>form=..`

`addresses/keys_<ver>_<arch>.csv` and `addresses/p2pk/p2pk_keys_<ver>_<arch>.csv`
carry, per `(pid, key)`: private key, both public keys, every output script and
script hash, WIFs, and the RNG provenance — counts of `RAND_add`/`RAND_bytes`
calls and bytes since the PID seed, the compact per-key call sequence, the
startup/per-key templates, and the key primitive. Column order is in each file
header and in `addresses/README.txt`.

`addresses/SHA256SUMS` covers the original artifacts; regenerate after adding
P2PK files.

## 8. Status

- P2PKH/P2SH sweep (9,830,100 addresses): complete, 0 hits, 0 unchecked.
- P2PK sweep (keys 0-9): complete, 6,553,400 script hashes, 0 hits, 0 unchecked.
- Keys 10-19: P2PKH/P2SH 9,830,100 addresses and P2PK 6,553,400 script hashes
  swept, 0 hits, 0 unchecked.
- 0.3.8 on-demand variants (keys 1-9, extra A8 counts 0..128): 11,796,120
  lookups, 0 hits, 0 unchecked.
- Stale unchecked entries from an interrupted run (87,320) were retried:
  0 hits, 0 remaining.
- Independent verification pass (second server, hardlinked copies):
  main 9,830,100; P2PK 6,553,400; keys 10-19 9,830,100; P2PK 10-19
  6,553,400; on-demand 11,796,120. All 0 hits, 0 unchecked after retries.
- Total unique lookups across all passes: 44,563,120. No hit anywhere.
- `hits.txt` empty at last check.

## 9. Operations notes

- This workspace runs inside an isolated container. Do not use bubblewrap or
  change host settings; run commands unsandboxed via approval.
- If execution stops with bwrap/403 errors, run `/permission` and select
  "ask for approval". This is the known fix.
- Run scans in persistent sessions, poll hits every ~5 minutes, and never
  interrupt a running scan unless it is failing.
