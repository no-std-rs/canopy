#!/usr/bin/env python3
"""Compile a 100% legally redistributable open-source (MIT + CC0 Public Domain) CNDB v2 database.

Combines ONLY clean, permissively licensed public data:
  - All 9,533 CC0 1.0 Public Domain SAE J2012 generic DTCs from `foerbsnavi/OBDex`
  - All 241 verified CANopy ECUs across 28 brands (including `commaai/opendbc` MIT ECUs)
  - All 96 SAE J1979 Mode 01 OBD-over-UDS `0xF4xx` DIDs + fixed-point `FormulaRecord`s
  - All 76 feature coding/secret DIDs + 28 service workflow DIDs

Outputs `.local/cndb/canopy_open_cc0.cndb` and verifies it via Rust `#![no_std]` `canopy db verify-cndb`.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

from compile_extracted_cndb import FLAG_READ, FLAG_SEC, FLAG_WRITE, pack_cndb_v2

ROOT = Path(__file__).resolve().parent.parent
OBDEX_DIR = ROOT / ".local" / "sources" / "OBDex" / "data" / "generic"
OUT_FILE = ROOT / ".local" / "cndb" / "canopy_open_cc0.cndb"
CANOPY_BIN = ROOT / "target" / "debug" / "canopy"

FAM_MAP = {"P": 0, "C": 1, "B": 2, "U": 3}


def parse_obdex_cc0() -> list[tuple[int, int, str]]:
    dtcs: list[tuple[int, int, str]] = []
    for yf in sorted(OBDEX_DIR.glob("*_enriched.yaml")):
        cur_code = None
        in_title = False
        for line in yf.read_text(errors="replace").splitlines():
            if line.startswith("- code: "):
                cur_code = line[8:].strip().strip('"').strip("'")
                in_title = False
            elif line.startswith("  title:"):
                in_title = True
            elif in_title and line.startswith("    en: "):
                if cur_code and re.fullmatch(r"[PCBU][0-9A-F]{4}", cur_code):
                    title = line[8:].strip().strip('"').strip("'")
                    code_u16 = (FAM_MAP[cur_code[0]] << 14) | int(cur_code[1:], 16)
                    dtcs.append((code_u16, 0, title))
                in_title = False
            elif line.startswith("  ") and not line.startswith("    "):
                in_title = False
    return dtcs


def main() -> None:
    t0 = time.monotonic()
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    # 1. All 9,533 CC0 Public Domain SAE J2012 generic DTCs
    dtcs = parse_obdex_cc0()
    assert len(dtcs) >= 9000, f"Expected >=9000 CC0 DTCs from OBDex, got {len(dtcs)}"

    # 2. All verified CANopy ECUs across all 28 brands
    brands_out = subprocess.check_output([str(CANOPY_BIN), "brands"], text=True)
    brands = [ln.split()[0] for ln in brands_out.splitlines()[1:] if ln.strip()]
    ecus: list[tuple[int, int, int, str, str]] = []
    dids: dict[int, tuple[int, int, int, str]] = {}

    for b in brands:
        snap = json.loads(subprocess.check_output([str(CANOPY_BIN), "scan", b, "--json"], text=True))
        for e in snap["ecus"]:
            req = int(e["tx"])
            rx = int(e["rx"])
            fl = 1 if e.get("ext") or req > 0x7FF else 0
            ecus.append((req, rx, fl, f"{b}:{e['name']}", e["subsystem"]))
        opts = json.loads(subprocess.check_output([str(CANOPY_BIN), "options", b, "--json"], text=True))
        for o in opts["options"]:
            if o["kind"] == "uds_did":
                fl = FLAG_READ | FLAG_WRITE | (FLAG_SEC if o["requires_security"] else 0)
                dids[int(o["id"])] = (fl, int(o["buf_len"]), 0xFFFF, o["title"])

    # 3. All 96 SAE J1979 Mode 01 0xF4xx DIDs + fixed-point formulas
    formulas = [
        (0, 0, 0, 0xFF, 100, 255, 0),       # 0: 0..100%
        (0, 0, 0, 0xFF, 1, 1, -40_000),     # 1: temp (A - 40 C)
        (1, 0, 0, 0xFF, 1, 4, 0),           # 2: RPM ((256A+B)/4)
        (1, 0, 0, 0xFF, 1, 1000, 0),        # 3: mV -> V
        (0, 0, 0, 0xFF, 1, 1, 0),           # 4: raw u8
        (1, 0, 0, 0xFF, 1, 100, 0),         # 5: MAF (g/s)
        (1, 0, 0, 0xFF, 1, 20, 0),          # 6: fuel rate (L/h)
    ]
    sae = json.loads(subprocess.check_output([str(CANOPY_BIN), "db", "dump-sae-json"], text=True))
    for p in sae["pids"]:
        pid = p["pid"]
        fidx = 0xFFFF
        if pid in (0x04, 0x11, 0x2C, 0x2E, 0x2F, 0x45, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x52, 0x5A, 0x5B):
            fidx = 0
        elif pid in (0x05, 0x0F, 0x46, 0x5C):
            fidx = 1
        elif pid == 0x0C:
            fidx = 2
        elif pid == 0x42:
            fidx = 3
        elif pid in (0x0B, 0x0D, 0x30, 0x33):
            fidx = 4
        elif pid == 0x10:
            fidx = 5
        elif pid == 0x5E:
            fidx = 6
        dids[0xF400 | pid] = (FLAG_READ, int(p["data_bytes"]), fidx, f"SAE_J1979_PID_{pid:02X}")

    # 4. All 28 service state DIDs + VIN + 256B CCF
    svcs = json.loads(subprocess.check_output([str(CANOPY_BIN), "service", "jlr", "--json"], text=True))
    for s in svcs["services"]:
        dids[int(s["state_did"])] = (FLAG_READ | (FLAG_SEC if s["requires_security"] else 0), 2, 0xFFFF, s["title"])
    dids[0xF190] = (FLAG_READ, 17, 0xFFFF, "Vehicle Identification Number (VIN)")
    dids[0xDE02] = (FLAG_READ | FLAG_WRITE | FLAG_SEC, 256, 0xFFFF, "Car Configuration File (256B CCF)")

    # 5. All MIT-licensed OVMS-3 real-world EV/PHEV ECU pairs & 1,286 UDS 0x22 DIDs
    ovms_path = ROOT / ".local" / "vdb-extracted" / "ovms_mit_catalog.json"
    if ovms_path.exists():
        ovms = json.loads(ovms_path.read_text())
        for v in ovms.get("vehicles", []):
            mod = v["module"].removeprefix("vehicle_")
            for tx_s, rx_s in v.get("ecu_pairs", []):
                tx = int(tx_s, 16)
                rx = int(rx_s, 16)
                if tx > 0 and rx > 0:
                    ecus.append((tx, rx, 1 if tx > 0x7FF else 0, f"ovms:{mod}:0x{tx:X}", "ev_mit"))
            for did_s in v.get("uds_22_dids", []):
                did_id = int(did_s, 16)
                if did_id not in dids:
                    dids[did_id] = (FLAG_READ, 0, 0xFFFF, f"OVMS_{mod.upper()}_{did_id:04X}")

    cndb = pack_cndb_v2(0xFFFE, ecus, dtcs, dids, formulas)
    OUT_FILE.write_bytes(cndb)

    res = json.loads(subprocess.check_output([str(CANOPY_BIN), "db", "verify-cndb", str(OUT_FILE)], text=True))
    assert res["ok"] is True
    elapsed = round(time.monotonic() - t0, 2)
    print(
        f"[PASS] Built & Rust-verified {OUT_FILE.name} ({len(cndb)/1024:.1f} KB, "
        f"CNDB v{res['version']}, {res['ecus']} ECUs, {res['dtcs']} CC0 DTCs, "
        f"{res['dids']} DIDs, {res['formulas_verified']} formulas) in {elapsed}s"
    )


if __name__ == "__main__":
    main()
