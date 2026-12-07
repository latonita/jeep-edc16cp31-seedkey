#!/usr/bin/env python3
"""Read stored diagnostic trouble codes (DTCs) from the ECU. READ-ONLY.

Tries OBD-II mode 03 and KWP2000 readDTCByStatusMask (0x18), decodes each to a P/C/B/U code,
and shows the KWP status bits. No security unlock needed; the ECU must be powered (ignition RUN).
This script never clears DTCs or writes anything.

  python scripts/read_dtc.py --port COM16
  python scripts/read_dtc.py --port COM16 --active    # only codes failing now / this cycle
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from edc16cp31 import kwp
from edc16cp31.elm327 import Elm327


def _show(results, active):
    shown = 0
    for code, st in results:
        if active and st is not None and not (st & 0x03):   # not failing now / this cycle
            continue
        print("    %s%s" % (code, kwp.status_str(st)))
        shown += 1
    if not shown:
        print("    (none)")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True, help="ELM327/OBDLink serial port, e.g. COM16")
    ap.add_argument("--active", action="store_true",
                    help="show only codes failing now/this cycle (cuts stored-history noise)")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()

    elm = Elm327(a.port, trace=a.trace)
    elm.open()
    try:
        print("# %s -> ECU %03X/%03X%s" % (elm.name, elm.req_id, elm.resp_id,
                                           "   [ACTIVE-ONLY]" if a.active else ""))
        kwp.tester_present(elm)

        print("\n== OBD-II mode 03 (stored DTCs) ==")
        try:
            _show(kwp.read_dtcs_obd(elm), a.active)
        except Exception as e:
            print("    (mode 03 not available: %s)" % e)

        print("\n== KWP readDTCByStatusMask (18 02 FF 00) ==")
        got = False
        for sub in (0x02, 0x00):
            try:
                res = kwp.read_dtcs_kwp(elm, sub=sub)
            except Exception as e:
                print("    (18 %02X not available: %s)" % (sub, e))
                continue
            if res:
                _show(res, a.active)
                got = True
                break
        if not got:
            print("    (none)")
        return 0
    finally:
        elm.close()


if __name__ == "__main__":
    sys.exit(main())
