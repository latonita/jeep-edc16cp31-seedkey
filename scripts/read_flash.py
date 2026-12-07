#!/usr/bin/env python3
"""Read EDC16CP31 flash over OBD (service 0x23). READ-ONLY.

Reading needs only the extended session (10 92) -- NO SecurityAccess unlock (verified on-car).
Readable window is the calibration/map region 0x191424..0x1F6F03; anything outside returns
7F 23 33 at any level (see flash_read_map.md). Flash offset == CPU address (external flash is
mapped at 0x00000000). Keep ignition ON (engine may be off); the PCM is only powered in RUN.

  # read a cal-window region, 0x40 bytes from 0x1F5490 (no unlock needed):
  python scripts/read_flash.py --port COM16 --start 0x1F5490 --length 0x40 --out rail.bin

  # confirm a tuned map is live, e.g. the IQ limiter at 0x1AB898:
  python scripts/read_flash.py --port COM16 --start 0x1AB898 --length 16

Pass --unlock 5 only to also exercise the SecurityAccess handshake (not needed to read); that
sends the security key, which counts as a SecurityAccess attempt, so it asks first (--yes skips).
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
    ap.add_argument("--unlock", type=int, choices=(1, 3, 5), default=None,
                    help="also run the SecurityAccess handshake at this level (NOT needed to "
                         "read; sends the security key)")
    ap.add_argument("--yes", action="store_true", help="send the key without the prompt (with --unlock)")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()

    elm = Elm327(a.port, trace=a.trace)
    elm.open()
    try:
        print("# %s -> PCM %03X/%03X" % (elm.name, elm.req_id, elm.resp_id))

        # Only --unlock sends a security key; confirm BEFORE touching the ECU so the handshake
        # and read run as one tight sequence (a pause lets the session lapse -> 7F 23 33).
        if a.unlock is not None and not a.yes:
            ans = input("Unlock L%d (sends the security key) and read 0x%06X..0x%06X? [y/N] "
                        % (a.unlock, a.start, a.start + a.length))
            if ans.strip().lower() not in ("y", "yes"):
                print("aborted -- nothing sent.")
                return 2

        kwp.prepare_flash_read(elm, unlock=a.unlock)      # tester present -> 10 92 [-> optional 27]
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
