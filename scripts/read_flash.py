#!/usr/bin/env python3
"""Read EDC16CP31 flash over OBD (service 0x23) after an L5 unlock. READ-ONLY.

Flash offset == CPU address on this ECU (external flash is mapped at 0x00000000).
Keep ignition ON (engine may be off); the PCM is only powered in RUN.

  # read the 3 security tables (L1/L3/L5), 0x60 bytes from 0x3CF94:
  python scripts/read_flash.py --port COM16 --start 0x3CF94 --length 0x60 --out tables.bin

  # read the 18-byte software-number string to verify this is the same build:
  python scripts/read_flash.py --port COM16 --start 0x190010 --length 18

Before the key is sent you get a one-line confirmation (bypass with --yes). The seed request
itself is harmless; sending the key is what counts as a SecurityAccess attempt.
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
    ap.add_argument("--start", type=lambda s: int(s, 0), required=True,
                    help="flash address (== CPU address), e.g. 0x3CF94")
    ap.add_argument("--length", type=lambda s: int(s, 0), required=True)
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=0x10,
                    help="bytes per 0x23 request (default 0x10)")
    ap.add_argument("--out", help="output .bin (default: print hex to stdout)")
    ap.add_argument("--yes", action="store_true", help="send the L5 key without the prompt")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()

    elm = Elm327(a.port, trace=a.trace)
    elm.open()
    try:
        print("# %s -> PCM %03X/%03X" % (elm.name, elm.req_id, elm.resp_id))

        # Confirm BEFORE touching the ECU: the unlock->read must run as one tight sequence
        # (any pause here lets the ECU session/security lapse -> 7F 23 33 on the read).
        if not a.yes:
            ans = input("Unlock L5 (sends the security key) and read 0x%06X..0x%06X? [y/N] "
                        % (a.start, a.start + a.length))
            if ans.strip().lower() not in ("y", "yes"):
                print("aborted -- nothing sent.")
                return 2

        kwp.prepare_flash_read(elm)                       # tester present -> 10 92 -> L5 unlock
        data = kwp.read_range(elm, a.start, a.start + a.length, chunk=a.chunk)
        if a.out:
            with open(a.out, "wb") as f:
                f.write(data)
            print("wrote %d bytes @%06X -> %s" % (len(data), a.start, a.out))
        else:
            print(data.hex(" "))
        return 0
    finally:
        elm.close()


if __name__ == "__main__":
    sys.exit(main())
