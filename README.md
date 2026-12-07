# Jeep Grand Cherokee WH CRD 3.0 EDC16CP31 OBD research toolkit

Reverse-engineering notes and a small, self-contained Python toolkit for the Bosch
**EDC16CP31** diesel engine ECU (Chrysler-badged OM642 3.0 V6 CRD, e.g. Jeep WK/WH Grand Cherokee).
Everything here was recovered from the ECU's own flash image and confirmed on the real ECU over
the OBD port — no bench rig, no ECU removal.

The headline result: the **SecurityAccess (service 0x27) seed→key algorithm and the L1/L3/L5
substitution tables**, recovered from the ECU's own flash and confirmed accepted by the real ECU.
(Note: reading flash back with **readMemoryByAddress (0x23)** turns out to need only the extended
session, *not* an unlock — see "Readable region" below; the seed→key is for the write/programming
path.) Full writeup: **[securityaccess.md](securityaccess.md)**.

> ⚠️ **Scope / safety.** For offline research and read-back on an ECU you own and are authorised to
> work on. Everything in this repo is **read-only** — it never writes, erases or resets the ECU.
> SecurityAccess on an engine ECU can touch emissions-relevant functions; use responsibly and in
> accordance with local law. A *wrong* key counts against the ECU's attempt counter and can cause a
> timed lockout (recoverable, never a brick); the tables here are hardware-confirmed, so the key is
> correct.

## Which device this is for

The addresses and tables are specific to this firmware build. Confirm your dump/ECU matches:

| Identifier | Value |
|---|---|
| HW/firmware | `EDC16CP31-8.x  MPC563 / RevB  CC_OFF 56/56/20  04.01.2005` |
| Bosch software number | `1037377140` (dataset `42139506`) |
| Bosch project | `P_395` |
| Mercedes designation | `CR4C-42W1-WH-160kW-ME-1905x036` |
| Chrysler part number | `56044189AI` |

The algorithm and the validator (`0x149A4`) are expected to be stable across the EDC16CP31 family,
but the **absolute table/flash offsets must be re-confirmed** on any dump with a different software
number. See the writeup for in-flash offsets of each identifier.

## Install

```
pip install -r requirements.txt     # just pyserial
```

## Verify the algorithm offline (no car)

```
python tests/test_seedkey.py
```

This checks the seed→key against the vectors the real ECU accepted (L1 `867CF1BF→4CAE72CD`,
L3 `46F2D193→09D736FE`, L5 `CFACC18A→35061394`).

## On the car (ELM327 / OBDLink on the OBD port)

Ignition ON (the PCM is only powered in RUN). Default serial is 115200 baud, 11-bit CAN, 500 kbit/s.

```
# show the L5 seed -> key without sending anything (safe dry run):
python scripts/securityaccess.py --port COM16 --level 5

# actually unlock L5:
python scripts/securityaccess.py --port COM16 --level 5 --send

# read flash back (read-only). Example: the rail-pressure region, 0x40 bytes from 0x1F5490:
python scripts/read_flash.py --port COM16 --start 0x1F5490 --length 0x40 --out rail.bin

# confirm a tuned map is live, e.g. the IQ limiter at 0x1AB898 (0x2710 = disabled):
python scripts/read_flash.py --port COM16 --start 0x1AB898 --length 16

# read stored diagnostic trouble codes (no unlock needed):
python scripts/read_dtc.py --port COM16
```

**Readable region (important).** `23` opens the **calibration / map window**
(`0x191424`–`0x1F6F03`, verified to the byte on-car) — the maps, limiters, boost and rail tables.
The ECU **read-protects the boot / security / code region** (`0x0`–`0x3FFFF`, incl. the seed-key
tables, VIN and bootloader), the dataset header (`0x190000`–`0x191423`) and the end-fill past the
window: a read there returns `7F 23 33` (securityAccessDenied). That boundary is by ECU design, not
a tool limitation, and **no security level lifts it**. Verified on-car: `0x1AB898`, `0x1B3E88`,
`0x1E67D2`, `0x1F5490` read; `0x190010`, `0x03CFF4`, `0x00D650`, `0x000000` do not. Full map and
firmware logic: [flash_read_map.md](flash_read_map.md).

**Reads need only the extended session — no unlock.** Verified on-car, the cal window reads
identically with no SecurityAccess at all and at L1/L3/L5; the seed-key level is irrelevant to
`0x23`. `read_flash.py` defaults to a session-only read (`10 92` → `23`); pass `--unlock N` only if
you want to exercise the SecurityAccess handshake. The seed→key algorithm is still the headline
result — it's just needed for *other* services (the flash-write path), not for reading.

## What you can do with it

| Goal | Command |
|---|---|
| Prove the algorithm offline (no car) | `python tests/test_seedkey.py` |
| Show the L5 seed → key, send nothing (safe) | `python scripts/securityaccess.py --port COM16 --level 5` |
| Confirm your L5 key is accepted on the car | `python scripts/securityaccess.py --port COM16 --level 5 --send` |
| Confirm a tuned map is live (IQ limiter) | `python scripts/read_flash.py --port COM16 --start 0x1AB898 --length 16` → `2710 …` = disabled |
| Dump the rail-pressure region to a `.bin` | `python scripts/read_flash.py --port COM16 --start 0x1F5490 --length 0x40 --out rail.bin` |
| Read any calibration/map region to a `.bin` | `python scripts/read_flash.py --port COM16 --start 0x1E67D2 --length 0x20 --out boost.bin` |
| Print a region as hex instead of a file | `python scripts/read_flash.py --port COM16 --start 0x1B3E88 --length 0x20` (omit `--out`) |
| Read stored DTCs (no unlock needed) | `python scripts/read_dtc.py --port COM16` |
| Read only currently-failing DTCs | `python scripts/read_dtc.py --port COM16 --active` |

`--chunk N` sets bytes per `0x23` request (default `0x10`); `--yes` skips the key-send prompt;
`--trace` prints the raw ELM327 exchange. All reads are read-only — nothing writes or resets the ECU.

## What it does *not* do

- No writing/flashing (no `0x34/0x36/0x37` download, no `0x2E` write, no `0x14` clear, no reset).
- No tune/file comparison — this repo is the seed-key + raw read story only.

## Layout

```
edc16cp31/
  seedkey.py    seed -> key algorithm + L1/L3/L5 tables (recovered from flash)
  elm327.py     standalone ELM327/OBDLink driver (pyserial; ISO-TP via the adapter)
  kwp.py        KWP2000 helpers: session, security access, read-memory, DTCs (read-only)
scripts/
  securityaccess.py  compute / send a SecurityAccess key
  read_flash.py      unlock L5 and read a flash range to a .bin
  read_dtc.py        read stored DTCs (OBD-II mode 03 + KWP 0x18)
tests/
  test_seedkey.py   offline vectors (runs without a car)
securityaccess.md   the full reverse-engineering writeup
```

## How it was derived

Entirely from the ECU's flash image: the seed→key **validator** at flash `0x000149A4`, the
**level-descriptor array** at `0x3CF70` (which maps each SecurityAccess level to a table), and the
five physical 8×4 tables from `0x3CF94` (only L1/L3/L5 are referenced). Then confirmed live on the
ECU — the L5 unlock opened `0x23` and read back flash matching known calibration values. Details,
memory map, and the "no level beyond L5" proof are in [securityaccess.md](securityaccess.md).
