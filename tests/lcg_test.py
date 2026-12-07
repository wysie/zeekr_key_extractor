#!/usr/bin/env python3
"""Tests for the LCG key-generation path (app >= 1.6.8 libenv.so).

The LCG math is pure Python, so the core tests need no APK or unicorn:

    python tests/lcg_test.py

Optionally pass a path to a 1.6.x libenv.so to also run the full resolver
and check the validated SEA row (env 4) against the known 1.5.3 values:

    python tests/lcg_test.py /path/to/libenv.so
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from zeekr_extract_secrets import LCGTableResolver  # noqa: E402

MULT = LCGTableResolver.MULT
INC = LCGTableResolver.INC
MASK = 0xFFFFFFFFFFFFFFFF


def lcg(seed: int, n: int) -> str:
    s = seed
    out = []
    for _ in range(n):
        s = (s * MULT + INC) & MASK
        out.append(chr((s >> 33) & 0xFF))
    return "".join(out)


def test_determinism():
    assert lcg(4, 32) == lcg(4, 32)
    assert lcg(0, 40) == lcg(0, 40)


def test_stream_properties():
    # raw LCG bytes span the full 0..255 range; Zeekr's per-row seeds are
    # what make the materialized key strings clean hex/alnum (checked by the
    # fixture test below). Here we verify the stream itself is well behaved.
    for seed in range(256):
        s = lcg(seed, 8)
        assert len(s) == 8
    # distinct seeds give distinct streams (no short cycles)
    assert len({lcg(s, 16) for s in range(64)}) == 64
    # the step function is exactly ((state >> 33) & 0xff)
    state = 12345
    for i in range(8):
        state = (state * MULT + INC) & MASK
        assert ord(lcg(12345, i + 1)[-1]) == (state >> 33) & 0xFF


def test_resolver_fixture(path: str):
    """Full emulation check against the known 1.5.3/SEA values (optional)."""
    assert LCGTableResolver.looks_like_lcg_format(path), "not an LCG-format libenv.so"
    rows = LCGTableResolver(path).find_rows()
    assert rows, "no rows resolved"
    sea = rows.get("4")
    assert sea and sea["access_key"], "env 4 row missing"
    # validated against com.zeekr.global 1.5.3 SEA column:
    assert sea["access_key"] == "beaac198bf3b4d71b8a1e5efae98795d", sea
    assert sea["secret_key"] == "2dupkc4563f1090138b34f9488a1cad1a6aaaccf", sea


def main():
    test_determinism()
    test_stream_properties()
    print("lcg math tests: OK")
    if len(sys.argv) > 1:
        test_resolver_fixture(sys.argv[1])
        print(f"resolver fixture ({sys.argv[1]}): OK")
    else:
        print("resolver fixture: skipped (pass a 1.6.x libenv.so path to run it)")


if __name__ == "__main__":
    main()
