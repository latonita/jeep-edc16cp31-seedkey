#!/usr/bin/env python3
"""Compute (and optionally send) the EDC16CP31 SecurityAccess key for a level.

Dry-run by default: it requests a seed (harmless, non-counting) and prints seed -> key
WITHOUT sending the key. Add --send to actually unlock. A wrong key counts as an attempt
and can trigger a timed lockout (never a brick); with this package's tables the key is correct.

  python scripts/securityaccess.py --port COM16 --level 5          # show L5 seed -> key (no send)
  python scripts/securityaccess.py --port COM16 --level 5 --send   # actually unlock L5
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from edc16cp31 import kwp
from edc16cp31.elm327 import Elm327


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True, help="ELM327/OBDLink serial port, e.g. COM16")
    ap.add_argument("--level", type=int, default=5, choices=[1, 3, 5])
    ap.add_argument("--send", action="store_true", help="actually send the key (unlock)")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()

    elm = Elm327(a.port, trace=a.trace)
    elm.open()
    try:
        print("# %s -> PCM %03X/%03X" % (elm.name, elm.req_id, elm.resp_id))
        kwp.tester_present(elm)
        kwp.security_access(elm, a.level, send=a.send)
        if not a.send:
            print("  (dry run -- no key sent; re-run with --send to unlock)")
    finally:
        elm.close()


if __name__ == "__main__":
    main()
