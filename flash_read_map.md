# EDC16CP31 — service 0x23 (readMemoryByAddress) readable memory map

What the PCM lets you read over OBD with `23 <addr> <len>`, versus what it refuses with
`7F 23 33` (securityAccessDenied). Flash offset == CPU address (external flash mapped at 0x0).
Established two independent ways and cross-checked:

> **Reads need only the extended session (`10 92`) — no SecurityAccess unlock.** Verified on-car:
> the cal window reads identically with no `27` at all, and at L1, L3 and L5. The seed-key level
> is irrelevant to `0x23` (the firmware's window check ignores it). The earlier belief that
> "`0x23` needs L5" was wrong — L5 was simply always present in prior tests.

1. **On-car** (OBDLink EX on COM16): a coarse sweep at 8 KB stride over the whole
   0x0–0x200000, then a byte-exact binary-search of each boundary with 1-byte reads.
2. **Firmware RE** (Ghidra): the `0x23` handler `ReadMemoryByAddress_Handler_23` @ `0x65F50`
   and its classifier `CheckReadAddressPermission` @ `0x65B24` — see
   `my-ecu/readback/map-reads/flash_read_permission_re.md`.

## Readable window

| | Address | Source |
|---|---|---|
| First readable byte | **`0x00191424`** | on-car (len=1) — matches firmware `win[0]` to the byte |
| Last readable byte | **`0x001F6F03`** | on-car (len=1) — firmware end `0x1F6F04` is **exclusive** |
| Size | `0x65AE0` (416,992 bytes) | the calibration / map dataset |

**Readable: `0x00191424` – `0x001F6F03` inclusive. Everything else returns `7F 23 33`.**

This is the calibration-dataset extent — maps, limiters, boost/rail tables. The dataset *header*
(`0x190000`–`0x191423`) and the *end-fill* past `0x1F6F03` up to the sector-aligned program
window top (`0x1F7000`) are excluded, which is why addresses like `0x190010` and `0x1FFFF0`
are denied even though they sit "near" the maps.

## Coarse sweep (8 KB stride, 256 probes, 0x0–0x1FFFFF)

| Range | Result |
|---|---|
| `0x000000` – `0x190000` | **DENIED** — entire boot/security/code region (seed-key tables `0x3CF94`, validator `0x149A4`, VIN `0xD650`, SW-number `0xCBEE` all below `0x40000`, never permitted at any level) |
| `0x192000` – `0x1F6000` | **OK** — inside the window |
| `0x1F8000` – `0x1FE000` | **DENIED** — past the window end |

Zero contradictions across all 256 probes; both exact boundaries fall inside their bracketing
probe pairs (`0x190000` denied / `0x192000` ok → `0x191424`; `0x1F6000` ok / `0x1F8000` denied
→ `0x1F6F03`).

## Why no unlock widens it

The classifier allows a range only if it lies inside the default window (level-independent) or
fully inside a per-security-level override region. The override lists only cover the lower-flash
regions and are populated only for a programming/development context — the L1/L3/L5 seed-key path
never activates them. No window and no override list — at *any* attainable level — covers
`0x0–0x3FFFF`, so the boot/security area is permanently `7F 23 33`. Unlocking L5 neither opens the
window (the session already does) nor extends it. The refusal is by ECU design, not a tool
limitation.

## Read requirements (verified on-car)

| Unlock | Cal-window read `0x1F5490` |
|---|---|
| none (just `10 92`) | ✅ readable |
| L1 / L3 / L5 | ✅ readable (identical) |

SecurityAccess level is irrelevant to `0x23` reads on this ECU.

Raw coarse data: `flash_read_map.csv` (addr,result).
