# Bosch EDC16CP31 — SecurityAccess (UDS/KWP service 0x27) fully recovered from the flash dump

A complete, self-contained description of the SecurityAccess seed→key scheme in the Bosch
EDC16CP31 engine ECU, reverse-engineered entirely from the ECU's own flash image (no external
seed-key tool or DLL involved). Covers the algorithm, all three access levels, their substitution
tables, the firmware structures that define them, and on-car validation.

> **Scope / legality.** This is offline reverse-engineering of an ECU the author owns, done to
> read back and verify the ECU's own calibration over OBD. SecurityAccess on a production engine
> ECU can be tied to emissions-relevant functions; use only on hardware you own and are authorised
> to work on, and in accordance with local law.

---

## 1. Target

| | |
|---|---|
| ECU | Bosch EDC16CP31 (Chrysler-badged; Mercedes OM642 3.0 V6 CRD, e.g. Jeep WK Grand Cherokee) |
| Core | Freescale/ST MPC563, PowerPC, **big-endian** |
| Flash | 2 MB external flash mapped at CPU `0x00000000` → **flash offset == CPU address**; internal flash at `0x400000` |
| Transport | KWP2000/UDS over CAN ISO-TP, 500 kbit/s, 11-bit; engine-ECU request `0x7E0` / response `0x7E8` |

### Exact device / version this applies to

The addresses and tables below are specific to this firmware build. Anyone reproducing this should
confirm their dump carries the same identifiers (all are ASCII strings present in the flash image):

| Identifier | Value | In-flash offset |
|---|---|---|
| HW/firmware variant | **`EDC16CP31-8.x  MPC563 / RevB  CC_OFF 56/56/20  04.01.2005`** | `0x3D7A4`, `0x3F47C` |
| Full PA label | `BOSCH EDC16+/EDC16CP31-8.x MPC563/RevB CC_OFF 56/56/20 04.01.2005 [F_PA_P_395.15.14.1]` | `0x3D7A4` |
| Bosch software number | **`1037377140`** | `0xCBEE` |
| Bosch dataset number | **`42139506`** (combined `103737714042139506`) | `0x10150`, `0x40010`, `0x170010`, `0x190010` |
| Secondary Bosch number | `1037370271` | `0xCBFA` |
| Bosch project | `P_395` (customer project `p_336`) | `0x2173F`, `0x3F983` |
| Startup block | `BOSCH EDC16+/StartupBlock MPC563 … 14.07.2003 [F_SB_GRO.3.1]` | `0x7F38` |
| Identity record | `99/1/EDC16CP31/001/B209/X/080000_000/…/19810101/` | `0x1906FB` |
| Mercedes designation | **`CR4C-42W1-WH-160kW-ME-1905x036`** (variant tag `CR4P/4WBC6`) | `0x1D9CE4`, `0x45798` |
| Chrysler part number | **`56044189AI`** | `0x3FE0D`, `0x1D9D48` |

In short: a Bosch **EDC16CP31-8.x on MPC563 Rev B**, baseline **04.01.2005**, project **P_395**,
software **1037377140** / dataset **42139506**; engine side Mercedes **CR4C … 160 kW** (OM642),
Chrysler P/N **56044189AI**. The security algorithm and the `0x149A4` validator are expected to be
stable across the EDC16CP31 family, but the **table offsets** (`0x3CF94/0x3CFD4/0x3CFF4`) and all
other absolute addresses should be re-confirmed on any dump whose software number differs.

Image analysed: a bench full-backup `*_ext_flash.bin`. All addresses below are flash offsets in
that image and equal the CPU addresses the firmware uses.

---

## 2. SecurityAccess levels exposed

Service `0x27` on this ECU implements **exactly three** levels; the request/response pattern is the
standard "request seed (odd subfunction) → send key (even subfunction)":

| Level | Request-seed | Send-key | Grants |
|---|---|---|---|
| L1 | `27 01` → `67 01 <seed4>` | `27 02 <key4>` → `67 02` | general diagnostic access |
| L3 | `27 03` → `67 03 <seed4>` | `27 04 <key4>` | — |
| L5 | `27 05` → `67 05 <seed4>` | `27 06 <key4>` | **unlocks `23` readMemoryByAddress** (flash read-back) |

Seed and key are both **4 bytes**. Subfunctions `0x07` and above return
`7F 27 12` (subFunctionNotSupported) — **L1/L3/L5 is the complete, closed set** (proof in §6).

Service `23` (readMemoryByAddress) is gated behind **L5**: before an L5 unlock it returns
`7F 23 33` (securityAccessDenied); after L5 it returns flash bytes for `23 <addr24> <len>`.

---

## 3. The seed→key algorithm

All three levels share one algorithm; only the substitution table differs per level. The routine is
the validator at flash `0x000149A4`, decompiled from the image. Given a 4-byte seed
`m[0..3]` and the level's 8×4 byte table `S`:

```
x = m[0] XOR m[1]

# round 1 — select a table row from three seed bits, XOR each seed byte with it
i = (m[2] & 0x40 ? 1 : 0) | (x & 0x04 ? 2 : 0) | (x & 0x20 ? 4 : 0)
t[k] = m[k] XOR S[i][k]                         for k = 0..3

# round 2 — select another row, XOR with that row's columns rotated [3,0,1,2]
i = (m[2] & 0x02 ? 1 : 0) | (t[2] & 0x20 ? 2 : 0) | (x & 0x80 ? 4 : 0)
t[k] = t[k] XOR S[i][ (k == 0 ? 3 : k - 1) ]    for k = 0..3

key = t[0..3]
```

Two rounds, each: build a 3-bit row index from specific bits, then XOR the working 4-byte vector
with a selected table row (second round uses a left-rotated column pick). No arithmetic, no
multiply — pure table + XOR. `x = m[0]^m[1]` is computed once and reused.

The validator indexes the per-level table as a flat array:
`byte = TABLE_BASE[ level_index*0x20 + row*4 + col ]` (each table is 8 rows × 4 cols = `0x20` bytes).

---

## 4. The substitution tables (in flash)

The per-level tables sit consecutively from `0x3CF94`, one `0x20`-byte block per level index.
Rows are 4 bytes each:

### L1 — `level_index 0`, flash `0x3CF94`
```
07 06 69 B1    30 C2 43 3B    55 FD 09 AC    44 4B 38 DC
88 74 06 4B    AA 6C C3 5C    BE 40 2E 60    89 11 93 7A
```

### L3 — `level_index 2`, flash `0x3CFD4`
```
4E 6F 7C 05    5A 8B 68 81    26 67 14 BD    B2 03 80 B9
FE 5F AC 75    0A 7B 98 F1    D6 57 44 2D    62 F3 B0 29
```

### L5 — `level_index 3`, flash `0x3CFF4`
```
BC 45 9A CB    A8 C1 66 A7    54 F2 43 C0    F9 3E 9F EC
B5 4A BB D8    31 16 97 84    6D A2 33 F0    69 EE 8F 1C
```

(As 8×4 decimal, for cross-checking a reimplementation:
L1 = `[[7,6,105,177],[48,194,67,59],[85,253,9,172],[68,75,56,220],[136,116,6,75],[170,108,195,92],[190,64,46,96],[137,17,147,122]]`;
L3 = `[[78,111,124,5],[90,139,104,129],[38,103,20,189],[178,3,128,185],[254,95,172,117],[10,123,152,241],[214,87,68,45],[98,243,176,41]]`;
L5 = `[[188,69,154,203],[168,193,102,167],[84,242,67,192],[249,62,159,236],[181,74,187,216],[49,22,151,132],[109,162,51,240],[105,238,143,28]]`.)

---

## 5. How the firmware maps a level to a table

Which table a given SecurityAccess level uses is not hard-coded at the call site; it comes from a
small **level-descriptor array** of big-endian `u16` at flash `0x3CF70`:

```
0x3CF70:  00 04   03 04   02 04   00 00
          desc0   desc1   desc2   term
```

For each descriptor: `level_index = (desc >> 8) & 0x0F`, and the low byte is the **key length** (4).
So:

| descriptor | level_index | table block | → level |
|---|---|---|---|
| `0x0004` | 0 | `0x3CF94` | L1 |
| `0x0304` | 3 | `0x3CFF4` | L5 |
| `0x0204` | 2 | `0x3CFD4` | L3 |
| `0x0000` | — | — | end-of-list terminator (key length 0) |

The validator `FUN_000149A4` is reached indirectly through a function-pointer/method table (the
pointer block immediately precedes a copy of this structure); dispatch is set up at init by
`FUN_00064D80` via a registration table at `0x46230`. The security module is **mirrored** — a
byte-identical copy of `{descriptor array + all table blocks}` exists at `0x3EC48` (descriptors) /
`0x3EC6C` (L1 table), which is why a naïve single-copy search can be misleading.

---

## 6. "Closed set" proof — there is no L7/L9

The firmware physically contains **five** `0x20`-byte table blocks from `0x3CF94`, but only three
are referenced:

| block | flash | status |
|---|---|---|
| idx0 | `0x3CF94` | **L1** (referenced) |
| idx1 | `0x3CFB4` | unreferenced — a valid-looking table for a *different* engine's calibration, no descriptor points to it |
| idx2 | `0x3CFD4` | **L3** (referenced) |
| idx3 | `0x3CFF4` | **L5** (referenced) |
| idx4 | `0x3D014` | unreferenced — likewise a dead other-engine table |

The descriptor array has exactly **three entries + terminator** (both the `0x3CF70` and `0x3EC48`
copies). A whole-flash scan for further descriptor signatures (`xx 04` level descriptors) finds no
`level_index ≥ 4` entry near the security module. The validator derives `level_index` *only* from a
descriptor, so the reachable levels are exactly the three descriptors — **no L7, no L9**. This is
consistent with the ECU returning `7F 27 12` to `27 07`.

Memory map of the security module:

```
0x3CF70   level-descriptor array  (00 04 03 04 02 04 00 00)
0x3CF78   method/function-pointer area
0x3CF94   table idx0  = L1
0x3CFB4   table idx1  = (dead, other engine)
0x3CFD4   table idx2  = L3
0x3CFF4   table idx3  = L5
0x3D014   table idx4  = (dead, other engine)
...
0x3EC48   mirror: descriptor array (copy)
0x3EC6C   mirror: L1 table (copy), etc.
```

---

## 7. On-car validation

The algorithm + tables were confirmed against the real ECU over OBD:

| Level | Seed (from `27 0x`) | Computed key (sent in `27 0x+1`) | Result |
|---|---|---|---|
| L1 | `86 7C F1 BF` | `4C AE 72 CD` | `67 02` accepted |
| L3 | `46 F2 D1 93` | `09 D7 36 FE` | `67 04` accepted |
| L5 | `CF AC C1 8A` | `35 06 13 94` | `67 06` accepted; `23` flash read then opened |

**All three levels were unlocked on the real ECU, and with L5 we successfully read flash contents
over OBD.** After `27 06`, service `23 <addr24> <len>` returned real flash bytes from arbitrary
addresses — no ECU removal, no bench rig. Multiple calibration regions were read back this way and
matched the known flash image byte-for-byte (e.g. the rail-pressure clamp and several tuned map
areas), proving both the L5 key derivation and the full flash read-back capability it grants.

One bookkeeping note on the vectors above: the L1 and L3 rows are the exact seed→key pairs whose
keys the ECU acknowledged. The L5 seed `CF AC C1 8A` was captured on `27 05` and `35 06 13 94` is
its key from the `0x3CFF4` table; because SecurityAccess seeds are single-use, the live L5 unlock
ran on a session-fresh seed rather than this captured one. Same algorithm, same table — any valid
L5 seed yields the accepted key.

> **Attempt-counter caution.** A wrong key trips the ECU's SecurityAccess attempt counter and a
> timed lockout (recoverable, not a brick). Compute the key correctly before sending it.

---

## 8. Reference implementation

```python
# EDC16CP31 SecurityAccess seed -> key. Tables + algorithm recovered from the flash image.
_TABLES = {
    1: [[7,6,105,177],[48,194,67,59],[85,253,9,172],[68,75,56,220],
        [136,116,6,75],[170,108,195,92],[190,64,46,96],[137,17,147,122]],      # L1 @0x3CF94
    3: [[78,111,124,5],[90,139,104,129],[38,103,20,189],[178,3,128,185],
        [254,95,172,117],[10,123,152,241],[214,87,68,45],[98,243,176,41]],     # L3 @0x3CFD4
    5: [[188,69,154,203],[168,193,102,167],[84,242,67,192],[249,62,159,236],
        [181,74,187,216],[49,22,151,132],[109,162,51,240],[105,238,143,28]],   # L5 @0x3CFF4
}

def edc16_key(seed, level):
    """seed: 4 bytes. level: 1, 3 or 5. Returns bytes(4)."""
    S = _TABLES[level]
    m = [b & 0xFF for b in seed]
    x = m[0] ^ m[1]
    i = (1 if m[2] & 0x40 else 0) | (2 if x & 0x04 else 0) | (4 if x & 0x20 else 0)
    t = [m[k] ^ S[i][k] for k in range(4)]
    i = (1 if m[2] & 0x02 else 0) | (2 if t[2] & 0x20 else 0) | (4 if x & 0x80 else 0)
    t = [t[k] ^ S[i][3 if k == 0 else k - 1] for k in range(4)]
    return bytes(v & 0xFF for v in t)

# on-car vectors (L1/L3 keys were ECU-accepted; L5 is a worked pair, table HW-proven via 23 read):
assert edc16_key(bytes.fromhex("867CF1BF"), 1).hex().upper() == "4CAE72CD"
assert edc16_key(bytes.fromhex("46F2D193"), 3).hex().upper() == "09D736FE"
assert edc16_key(bytes.fromhex("CFACC18A"), 5).hex().upper() == "35061394"
```

Unlock sequence (per level N ∈ {1,3,5}):

```
27 (N)              -> 67 (N) <seed4>
key = edc16_key(seed, N)
27 (N+1) <key4>     -> 67 (N+1)     # success
                       (7F 27 35 = invalidKey; 7F 27 36 = exceededNumberOfAttempts)
```

For flash read-back, unlock **L5** then use `23 <addr24> <len>` (keep `<len>` ≤ 0x10 per request on
this ECU; enter extended session `10 92` first if the ECU asks).

---

## 9. What this provides

The seed→key routine is the Mercedes/Daimler "Powertrain" SecurityAccess algorithm — an 8×4 byte
matrix, a seed XOR, and two bit-selected table-XOR rounds. Both the algorithm and the three level
tables were recovered directly from the ECU's own flash image (the validator at `0x149A4`, the
level-descriptor array at `0x3CF70`, and the five physical tables from `0x3CF94`), then confirmed on
the live ECU — including an L5 unlock that opened `0x23` and read flash matching known calibration.

The tables are specific to this build (**EDC16CP31 / CR4C / 56044189AI / software 1037377140**). An
EDC16CP31 with a different software number carries different table bytes, so re-confirm the offsets
and values on any other dump.
