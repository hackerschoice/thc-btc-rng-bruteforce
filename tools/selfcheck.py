import sys
sys.path.insert(0, "tools")
import debian_rng as d

CASES = [
    # arch, pid, program, n_keys, key_index, field, expected
    (d.LE32, 31337, "0.8.6-qt", 2, 0, "CPKH", "12x69G2mRProxCiKgZxSrUSWJreJfWDn3b"),
    (d.LE32, 31337, "0.8.6-qt", 2, 1, "CPKH", "1MhpFapcCM4qAxZhNTSzE8jiAQPBWXjBBN"),
    (d.LE32, 31337, "0.8.6-qt", 101, 100, "CPKH", "16ewwAwgLzuykY6pLEvHzpS5NPfrcEAvZi"),
    (d.LE32, 31337, "0.8.6-qt", 101, 100, "CSH", "3CPBGXQxdGy9SuWW995NTcJ678ccBVG8bc"),
    (d.LE32, 31337, "0.3.24", 3, 0, "UPKH", "1FkLYqPpfKPAR6EZh2RC6sDwTUA6Axb1XQ"),
    (d.LE32, 31337, "0.3.24", 3, 0, "CPKH", "1Ch2uu8nUDQrtn8ZmNDZNrnkcaKJzn2g4d"),
    (d.LE32, 31337, "0.3.24", 3, 0, "CSH", "32k8SCD2EkJCXgaQarVYEpzREMxSGu6huN"),
    (d.LE32, 31337, "0.3.24", 3, 1, "UPKH", "1Q9Fj9JnVbvWBLu21AM3XY7VMCy2DpK8Ex"),
    (d.LE32, 31337, "0.3.24", 3, 1, "CPKH", "14sDGtCYHNqn1rwqXx8ZRBVt19vX4ytib3"),
    (d.LE32, 31337, "0.3.24", 3, 1, "CSH", "31rT4QFXcJHcdipbaNZfT9TmZXGwVHJDy9"),
    (d.LE32, 31337, "0.3.24", 3, 2, "UPKH", "1FEQrQ1cvwuH19eT8knqUHjsjAuvtvQFPr"),
    (d.LE32, 31342, "0.3.24", 2, 0, "UPKH", "1f9zW98RUdaNUvpQCiFeWRz6Ns5GGTsyh"),
    (d.LE32, 31342, "0.3.24", 2, 0, "CPKH", "1NCbVqf4fqPYNrbLEybUqukA71WXTgFPd8"),
    (d.LE32, 31342, "0.3.24", 2, 0, "CSH", "34S6vMKpjcuPmQT3D1o55bKq7z2agg7Qpe"),
    (d.LE32, 31342, "0.3.24", 2, 1, "UPKH", "1HeXLUdkuC7pbwfuu7XRrhP5gVvzxGsoPL"),
    (d.LE32, 31342, "0.3.24", 2, 1, "CPKH", "16uQGb6aEfxR4swV9ze6C4p5AGdFsAqZnQ"),
    (d.LE32, 31342, "0.3.24", 2, 1, "CSH", "34kA1xsgTwu5uSBm1GzSCcVEsCDjKegUrY"),
    (d.LE64, 31337, "0.8.6-qt", 1, 0, "CPKH", "1ERT6h4XfbjVsnMW6TdNi2p1DwcWZfSpff"),
    (d.LE64, 31337, "0.8.6-d", 1, 0, "UPKH", "1B3HgvHC7vcppNGWtQRVVDqoTAqb5VVQST"),
    (d.LE64, 31337, "0.8.6-d", 1, 0, "CPKH", "16nDnwGcQ9EUbveRBKQzzWAWS39tbuHgTJ"),
    (d.LE64, 31337, "0.8.6-d", 1, 0, "CSH", "3CrxV6FcHXPYjoPxHnq6W7DtXB85yTrDe9"),
]

cache = {}
failed = 0
for arch, pid, prog, n, idx, field, expected in CASES:
    key = (arch.name, pid, prog, n)
    if key not in cache:
        cache[key] = d.run_program(arch, pid, prog, n)
    got = cache[key][idx][field]
    ok = got == expected
    failed += not ok
    print(("PASS" if ok else "FAIL"), arch.name, prog, "pid", pid, "key", idx, field, got,
          "" if ok else f"expected {expected}")
print(f"\n{len(CASES)-failed}/{len(CASES)} vectors passed")
sys.exit(1 if failed else 0)
