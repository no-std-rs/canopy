# Changelog

All notable changes to `CANopy` will be documented in this file.

## [0.1.0] - 2026-12-18

### Features
- Zero-allocation `#![no_std]` `canopy-proto` (CAN/CAN-FD, ISO-TP, SAE J1979 OBD-II, ISO 14229-1 UDS, ISO 14230-3 KWP2000, DBC signal decoder, SAE J2012 DTC codecs, and strict read-only payload guardrails).
- Zero-allocation, zero-copy `#![no_std]` `canopy-db` (`CNDB` v2 binary vehicle catalog format, 96 SAE J1979 Mode 01 PIDs, 28 brand protocol profiles, 76 coding options, 28 service workflows, and verified garage profiles for Land Rover Discovery 4 / LR4, Toyota Prius+ ZVW40, and Nissan Leaf ZE1).
- Deterministic `#![no_std]` + `alloc` `canopy-emu` multi-brand vehicle emulator (28 brands, 264 ECUs, full UDS/KWP/GMLAN/SSM support, 256B CCF, flash transfer, and discrepancy logging).
- `canopy-adapters` virtual ELM327/STN (`ATCAF0`/`ATCFC0` manual ISO-TP, `ATSW`, `ATSP 1..C`), ISO 13400-2 DoIP server/client, serial/TCP ELM327 client, legacy bus codecs, and Linux SocketCAN support.
- `canopy-capture` read-only vehicle scanner, snapshotter, and multi-session DTC diff engine.
- `canopy-cli` CLI (`emu`, `scan`, `garage`, `discover`, `sniff`, `options`, `service`, `db`, `validate-all`), plus open-source `tools/bt_elm327.py`, `tools/cross_validate_3p.py`, and `tools/compile_open_cndb.py`.
