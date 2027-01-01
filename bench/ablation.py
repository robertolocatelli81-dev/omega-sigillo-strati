# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""What an LBS verification of 0.2.0 spends outside the libraries: the check of R in Python (SPEC §7) and the closed JSON
reader on the pinned keys (SPEC §6), each switched off in turn. The four ways run in turn, each in its own process, so
that the load of the machine falls on all of them alike. A way that is switched off is not a verifier: only its time is read.

Usage: python bench/ablation.py [rounds, default 5]
"""
import json
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WAYS = ("as released", "without the check of R", "with json.loads", "without both")

sys.path.insert(0, os.path.join(ROOT, "src"))
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402


def one(way: str) -> float:
    from sigillo_strati import core as C, generate, sign, verify
    keys, data = generate("medio"), os.urandom(1024)
    seal = sign(data, keys)
    if way in WAYS[1::2]:
        C.ed25519_order.r_problem = lambda sig: None
    if way in WAYS[2:]:
        C.jsonio.json_loads_strict = json.loads
    assert verify(data, seal, keys.public).ok and not verify(data + b"!", seal, keys.public).ok   # positive control
    times = []
    for _ in range(1500):
        t = time.perf_counter()
        verify(data, seal, keys.public)
        times.append(time.perf_counter() - t)
    return statistics.median(times) * 1000


if __name__ == "__main__":
    if private_keys(sys.argv[1:]):
        print(KEY_AS_ARGUMENT, file=sys.stderr)
        sys.exit(2)
    if len(sys.argv) == 3 and sys.argv[1] == "--one":
        print(one(sys.argv[2]))
        sys.exit(0)
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    got = {w: [] for w in WAYS}
    for _ in range(rounds):
        for w in WAYS:
            got[w].append(float(subprocess.run([sys.executable, __file__, "--one", w], capture_output=True, text=True, check=True).stdout))
    for w in WAYS:
        print("%-24s median of %d rounds %.3f ms (min %.3f, max %.3f)" % (w, rounds, statistics.median(got[w]), min(got[w]), max(got[w])))
