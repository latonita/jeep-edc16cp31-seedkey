"""Minimal standalone ELM327 / STN (OBDLink) driver for KWP2000/UDS over ISO-TP.

CAN ISO 15765-4, 11-bit, 500 kbit/s. We let the adapter do ISO-TP (ATCAF1): requests are
sent as service-byte hex and the reassembled response is parsed back. Only dependency is
pyserial. Read-only use here, but the transport itself is service-agnostic.
"""
import re
import time

import serial


class Elm327:
    def __init__(self, port, baud=115200, req_id=0x7E0, resp_id=0x7E8, timeout=5.0, trace=False):
        self.port = port
        self.baud = baud
        self.req_id = req_id
        self.resp_id = resp_id
        self.timeout = timeout
        self.trace = trace
        self.ser = None
        self.name = "ELM327 %s" % port

    def open(self):
        self.ser = serial.Serial(self.port, self.baud, timeout=0.2)
        init = [
            "ATZ",          # reset
            "ATE0",         # echo off
            "ATL0",         # linefeeds off
            "ATS0",         # spaces off
            "ATH0",         # headers off
            "ATAT1",        # adaptive timing (waits through 7F..78 responsePending)
            "ATSP6",        # protocol 6 = ISO 15765-4 CAN 11-bit / 500k
            "ATSH%03X" % self.req_id,     # request header (7E0)
            "ATCRA%03X" % self.resp_id,   # accept only responses from 7E8
            "ATFCSH%03X" % self.req_id,   # flow-control header
            "ATFCSD300000",               # flow-control data 30 00 00
            "ATFCSM1",                    # flow-control mode 1 (use the above)
            "ATCAF1",                     # CAN auto-formatting ON (adapter does ISO-TP)
        ]
        for cmd in init:
            self._cmd(cmd, wait=2.5 if cmd == "ATZ" else 1.0)

    def close(self):
        if self.ser:
            try:
                self.ser.close()
            except Exception:
                pass

    # -- low level ----------------------------------------------------------
    def _cmd(self, s, wait):
        self.ser.reset_input_buffer()
        if self.trace:
            print("  >>", s)
        self.ser.write((s + "\r").encode())
        return self._read_until_prompt(wait)

    def _read_until_prompt(self, wait):
        end = time.time() + wait
        buf = bytearray()
        while time.time() < end:
            c = self.ser.read(1)
            if not c:
                continue
            if c == b">":
                break
            buf += c
        txt = buf.decode("ascii", "replace")
        if self.trace:
            print("  <<", repr(txt))
        return txt

    _ERR = {"NODATA", "STOPPED", "?", "UNABLETOCONNECT", "CANERROR", "BUFFERFULL",
            "DATAERROR", "BUSERROR", "FBERROR", "ERROR", "BUSINIT:ERROR", "BUSBUSY"}

    def _parse(self, txt):
        """Return the final response PDU as bytes, or None if only responsePending/empty seen."""
        lines = [l.strip() for l in txt.replace("\r", "\n").split("\n")]
        lines = [l for l in lines if l and l != ">"]
        msgs = []
        i = 0
        while i < len(lines):
            l = lines[i]
            if l.upper().replace(" ", "") in self._ERR:
                raise IOError("ELM error: %s" % l)
            # multi-frame ISO-TP block: a bare length line then "0:", "1:", ... lines
            if re.fullmatch(r"[0-9A-Fa-f]{1,4}", l) and i + 1 < len(lines) and ":" in lines[i + 1]:
                total = int(l, 16)
                data = bytearray()
                j = i + 1
                while j < len(lines) and ":" in lines[j]:
                    data += bytes.fromhex(lines[j].split(":", 1)[1].replace(" ", ""))
                    j += 1
                msgs.append(bytes(data[:total]))
                i = j
                continue
            # single-frame hex line
            clean = l.replace(" ", "")
            if re.fullmatch(r"[0-9A-Fa-f]+", clean) and len(clean) % 2 == 0:
                msgs.append(bytes.fromhex(clean))
            i += 1
        real = [m for m in msgs if not (len(m) >= 3 and m[0] == 0x7F and m[2] == 0x78)]
        return real[-1] if real else None

    def request(self, pdu, allow_retry=True):
        """Send a PDU (iterable of ints / bytes), return the response PDU bytes.

        allow_retry re-sends on an only-pending / empty read; set False for the key send
        (27 06) so a timed-out unlock is never silently attempted twice.
        """
        hexs = bytes(pdu).hex().upper()
        tries = 3 if allow_retry else 1
        last = None
        for _ in range(tries):
            txt = self._cmd(hexs, wait=self.timeout)
            resp = self._parse(txt)
            if resp is not None:
                return resp
            last = txt
        raise IOError("no final response from ECU (only pending/empty): %r" % last)
