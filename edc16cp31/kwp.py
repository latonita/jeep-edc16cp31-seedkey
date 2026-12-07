"""KWP2000/UDS helpers for the EDC16CP31: SecurityAccess (0x27) and readMemoryByAddress (0x23).

Read-only. The only requests sent are: 3E 01 (tester present), 10 92 (extended session),
27 LL / 27 LL+1 (security access), 23 <addr3> <len1> (memory read). Nothing writes or resets.

On this ECU service 0x23 is allowed in the extended diagnostic session (10 92) alone -- it needs
NO SecurityAccess unlock (verified on-car: the calibration window reads identically with no 27,
and at L1/L3/L5; the seed-key level is irrelevant to 0x23). Request flow for a read is just:
tester present -> 10 92 -> 23. The 27 unlock is kept available for other services (flash write).
"""
import time

from .seedkey import edc16_key

NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "invalidFormat", 0x21: "busy", 0x22: "conditionsNotCorrect",
    0x31: "requestOutOfRange", 0x33: "securityAccessDenied", 0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts", 0x37: "requiredTimeDelayNotExpired",
    0x78: "responsePending", 0x80: "serviceNotSupportedInActiveSession",
}


class Negative(Exception):
    def __init__(self, sid, code):
        self.sid, self.code = sid, code
        super().__init__("7F %02X %02X (%s)" % (sid, code, NRC.get(code, "?")))


def _req(elm, pdu, **kw):
    pdu = bytes(pdu)
    resp = bytes(elm.request(pdu, **kw))
    if resp[:1] == b"\x7f" and len(resp) >= 3:
        raise Negative(resp[1], resp[2])
    if not resp or resp[0] != pdu[0] + 0x40:
        raise IOError("unexpected response to %s: %s" % (pdu.hex(" "), resp.hex(" ")))
    return resp


def tester_present(elm):
    try:
        _req(elm, b"\x3e\x01")
    except Exception:
        pass


def extended_session(elm):
    """10 92 -> 50 92. Required before 0x23 on this ECU."""
    return _req(elm, b"\x10\x92")


def security_access(elm, level, send=True, verbose=True):
    """27 LL -> seed; compute key; if send, 27 LL+1 <key>. Returns (seed, key).

    The seed request is harmless and does not count against the attempt counter. Sending the
    key does: a wrong key counts as an attempt and can trigger a timed lockout (never a brick).
    With correct tables (this package) the key is correct, so sending is safe.
    """
    r = _req(elm, bytes([0x27, level]))
    seed = r[2:6]
    if not any(seed):
        if verbose:
            print("  L%d: already unlocked (zero seed)" % level)
        return seed, None
    key = edc16_key(seed, level)
    if verbose:
        print("  L%d: seed %s -> key %s" % (level, seed.hex().upper(), key.hex().upper()))
    if not send:
        return seed, key
    # key send: no auto-retry, so a timed-out unlock is never silently attempted twice
    _req(elm, bytes([0x27, level + 1]) + key, allow_retry=False)
    if verbose:
        print("  L%d: unlocked" % level)
    return seed, key


def prepare_flash_read(elm, unlock=None, verbose=True):
    """Make 0x23 work: tester present -> 10 92 (that is all a read needs). Call immediately
    before reading (no long user pause, or the session lapses on the S3 timeout).

    unlock: None (default) = session only, no SecurityAccess (correct for reads). Pass a level
    (1/3/5) to also run the 27 handshake -- not needed for reading, only to exercise it."""
    tester_present(elm)
    extended_session(elm)
    if unlock is not None:
        security_access(elm, unlock, send=True, verbose=verbose)


def read_memory(elm, addr, length, recover=True):
    """23 <addr3> <len1> -> bytes. Needs the extended session (no unlock). If the ECU has let
    the session lapse (7F 23 33/80/11), re-enter it once and retry."""
    req = bytes([0x23, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF, length & 0xFF])
    try:
        r = _req(elm, req)
    except Negative as e:
        if recover and e.code in (0x33, 0x80, 0x11):
            prepare_flash_read(elm, verbose=False)
            r = _req(elm, req)                 # one retry after re-establishing access
        else:
            raise
    data = r[1:]
    if len(data) < length:
        raise IOError("short read @%06X: wanted %d got %d (%s)" % (addr, length, len(data), r.hex(" ")))
    return data[:length]


def read_range(elm, start, end, chunk=0x10, progress=True):
    """Read [start, end) in <= chunk-byte requests. Returns bytes."""
    out = bytearray()
    a = start
    t0 = time.monotonic()
    while a < end:
        n = min(chunk, end - a)
        out += read_memory(elm, a, n)
        a += n
        if progress:
            done = a - start
            rate = done / max(time.monotonic() - t0, 1e-3)
            print("\r  %06X  %d/%d bytes  %.0f B/s " % (a, done, end - start, rate), end="")
    if progress:
        print()
    return bytes(out)


# -- DTCs (read-only; no unlock needed) ---------------------------------------
_SYS = {0: "P", 1: "C", 2: "B", 3: "U"}

# status-mask bit names (KWP2000; exact meaning varies by implementation)
STATUS_BITS = [
    (0x01, "failedNow"), (0x02, "failedThisCycle"), (0x04, "pending"),
    (0x08, "confirmed"), (0x40, "notRunThisCycle"), (0x80, "MIL-req"),
]


def decode_dtc(hi, lo):
    """2-byte DTC -> Pxxxx/Cxxxx/Bxxxx/Uxxxx (SAE J2012)."""
    return "%s%d%X%X%X" % (_SYS[(hi >> 6) & 3], (hi >> 4) & 3, hi & 0xF, (lo >> 4) & 0xF, lo & 0xF)


def status_str(st):
    if st is None:
        return ""
    on = [n for m, n in STATUS_BITS if st & m]
    return " [%s]" % ",".join(on) if on else " [0x%02X]" % st


def read_dtcs_obd(elm):
    """OBD-II mode 03 (stored DTCs). Returns [(code, None), ...]."""
    body = _req(elm, b"\x03")[1:]
    if len(body) % 2 == 1:
        body = body[1:]                      # strip a leading count byte if present
    out = []
    for i in range(0, len(body) - 1, 2):
        hi, lo = body[i], body[i + 1]
        if hi or lo:
            out.append((decode_dtc(hi, lo), None))
    return out


def read_dtcs_kwp(elm, sub=0x02, mask=0xFF):
    """KWP readDTCByStatusMask (18 <sub> <mask> 00). Returns [(code, status), ...].

    sub 0x02 = by status mask, sub 0x00 = all identified. status is the per-DTC status byte
    (see STATUS_BITS) when the ECU returns 3-byte records.
    """
    body = _req(elm, bytes([0x18, sub, mask, 0x00]))[1:]
    if body:
        body = body[1:]                      # count byte
    rec = 3 if (body and len(body) % 3 == 0) else 2
    out = []
    for i in range(0, len(body) - rec + 1, rec):
        hi, lo = body[i], body[i + 1]
        if hi or lo:
            out.append((decode_dtc(hi, lo), body[i + 2] if rec == 3 else None))
    return out
