"""Offline test: the seed -> key vectors confirmed on the real ECU. Runs without a car.

    python tests/test_seedkey.py        # or: pytest tests/
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from edc16cp31.seedkey import VECTORS, edc16_key


def test_hardware_vectors():
    for seed, level, key in VECTORS:
        assert edc16_key(seed, level) == key, (
            "L%d %s expected %s got %s" % (level, seed.hex(), key.hex(), edc16_key(seed, level).hex()))


def test_seed_length_guard():
    for bad in (b"", b"\x01", b"\x01\x02\x03", b"\x01\x02\x03\x04\x05"):
        try:
            edc16_key(bad, 1)
        except ValueError:
            continue
        raise AssertionError("expected ValueError for %d-byte seed" % len(bad))


def test_bad_level():
    try:
        edc16_key(b"\x01\x02\x03\x04", 2)
    except ValueError:
        return
    raise AssertionError("expected ValueError for level 2")


if __name__ == "__main__":
    test_hardware_vectors()
    test_seed_length_guard()
    test_bad_level()
    for seed, level, key in VECTORS:
        print("L%d  %s -> %s  OK" % (level, seed.hex().upper(), edc16_key(seed, level).hex().upper()))
    print("all tests pass")
