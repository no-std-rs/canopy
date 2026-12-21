# CANopy

**Zero-allocation `#![no_std]` Rust automotive observability, OBD-II/UDS protocol engine, multi-brand ECU emulator, and read-only vehicle knowledge database.**

Runs everywhere: bare-metal microcontrollers (ESP32 RISC-V, ARM Cortex-M), WebAssembly, embedded Linux / Android, and host workstations.

## Design Philosophy

1. **Emulator-First & Cross-Validated**: Every vehicle brand profile starts as a deterministic `#![no_std]` multi-ECU virtual vehicle emulator (`canopy-emu`) exposed over virtual ELM327/STN (TCP, PTY, Bluetooth Classic SPP, and BLE GATT), DoIP, or SocketCAN. Third-party diagnostic apps and libraries (`python-OBD`, `udsoncan`, Car Scanner, LeafSpy, Dr. Prius, EOBD Facile) run against the emulator while every AT command, CAN/ISO-TP exchange, and discrepancy is logged.
2. **Clean-Room `#![no_std]` Core**: `canopy-proto` and `canopy-db` implement zero-allocation protocol codecs and zero-copy flash/`mmap`-friendly `CNDB` v2 vehicle knowledge tables verified against the same emulator.
3. **Read-Only by Construction**: Production client queries enforce a strict read-only service boundary (`check_read_only_uds`: OBD-II Modes `01/02/03/06/07/09/0A`; UDS `0x10` default/extended session, `0x19` ReadDTCInformation, `0x22` ReadDataByIdentifier, `0x3E` TesterPresent; KWP `0x13/0x17/0x18/0x1A/0x21`) so observability tooling cannot accidentally clear DTCs, alter coding/CCF, or actuate hardware.

## Workspace Crates

| Crate | `#![no_std]` | Role |
|---|---|---|
| `canopy-proto` | zero-alloc | Link-layer specs, CAN/CAN-FD frames, ISO-TP (ISO 15765-2 classic & 64-byte CAN-FD), DBC signal decoder, read-only OBD-II & UDS/KWP/GMLAN/SSM codecs, DTC decoding |
| `canopy-db` | zero-alloc, zero-copy | Immutable binary `CNDB` v2 vehicle/ECU/PID/DTC/DID/formula catalog, 96 SAE J1979 Mode 01 PIDs, 28 brand protocol profiles, deep garage profiles (LR4, Prius+ ZVW40, Leaf ZE1), 76 coding options, and 28 service/reset workflow specs readable directly from flash or `mmap` |
| `canopy-emu` | `alloc` | Deterministic multi-brand virtual vehicle & ECU emulator (28 brands, 266 ECUs): full ISO 14229-1 UDS (`0x10..0x85`), ISO 14230-3 KWP2000, 256B multi-frame CCF, flash transfer (`0x34..0x37`), all 28 service/reset workflows, dynamic telemetry physics, fault injection, and discrepancy tracking |
| `canopy-adapters` | `alloc` + optional `std` | Virtual ELM327/STN (`ATCAF0`/`ATCFC0`, `ATSW`, `ATSP 1..C`), serial/TCP ELM327 client, ISO 13400-2 DoIP gateway & TCP server/client, legacy links (KWP K-line, ISO 9141-2, J1850 PWM/VPW, BMW DS2, VW TP 2.0, SAE J1939), Linux SocketCAN (`vcan0`/`can0`), and incremental JSONL session logging |
| `canopy-capture` | `alloc` | Clean read-only `CanopyScanner`, immutable `VehicleSnapshot`, and multi-session DTC diffing |
| `canopy-cli` | `std` | CLI to run ELM327/DoIP/SocketCAN brand emulators, scan vehicles, read garage dashboards, run strictly read-only ECU/DID/LID/CCF discovery & backups, passively decode CAN logs (`sniff`), exercise options & 28 service workflows, build/inspect `.cndb` catalogs, and validate all 28 brands |

## Quickstart

```sh
# List all 28 emulated brand profiles
cargo run -p canopy-cli -- brands

# Validate all 28 brands (266 ECUs, read-only scanner + CNDB zero-copy + ELM327 oracle)
cargo run -p canopy-cli -- validate-all

# Run a clean read-only scan against the Land Rover Discovery 4 / LR4 emulator
cargo run -p canopy-cli -- scan jlr

# Deep read-only telemetry dashboards for LR4 (L319), Prius+ (ZVW40), and Leaf ZE1
cargo run -p canopy-cli -- garage all
cargo run -p canopy-cli -- garage leaf-ze1 --elm-serial /dev/rfcomm0 --baud 115200

# Strictly read-only ECU + UDS 0x22 DID + KWP 0x21 LID discovery & CCF/battery backup
cargo run -p canopy-cli -- discover lr4 --sweep-kwp21 --backup-out lr4_backup.json
cargo run -p canopy-cli -- discover --elm-serial /dev/ttyUSB0 --sweep-kwp21 --backup-out real_backup.json

# Strictly passive (zero-TX) CAN log decoder (.crtd / SavvyCAN .csv / candump) + JLR 0x401 CCF capture
cargo run -p canopy-cli -- sniff lr4 --replay lr4_ms_can.candump --ccf-out lr4_passive_ccf.json

# Expose a brand emulator over TCP ELM327, ISO 13400-2 DoIP, or Linux SocketCAN
cargo run -p canopy-cli -- emu jlr --bind 0.0.0.0:35000
cargo run -p canopy-cli -- emu jlr --doip 127.0.0.1:13400
cargo run -p canopy-cli -- emu jlr --socketcan vcan0

# Build and zero-copy inspect an immutable binary CNDB v2 vehicle catalog
cargo run -p canopy-cli -- db build all all28.cndb
cargo run -p canopy-cli -- db inspect all28.cndb

# Verify bare-metal #![no_std] compilation (ESP32 RISC-V & ARM Cortex-M4F)
cargo check -p canopy-proto -p canopy-db --target riscv32imc-unknown-none-elf --no-default-features
cargo check -p canopy-proto -p canopy-db -p canopy-emu -p canopy-capture -p canopy-adapters --target thumbv7em-none-eabi --no-default-features
```

## Mock Bluetooth ELM327 for Android Apps

Expose any brand emulator as a real discoverable Bluetooth OBD-II dongle on Linux BlueZ — supporting **Bluetooth Classic SPP (RFCOMM)** and **BLE GATT UART (`FFF0` + `18F0`)**:

```sh
cargo build -p canopy-cli
python3 tools/bt_elm327.py jlr --name OBDII --auto-pair --session-dir /tmp/canopy-bt-jlr
```

Every interaction is flushed incrementally to `raw_at.jsonl`, `trace.jsonl`, and `discrepancies.jsonl`.

## 3rd-Party Cross-Validation (`python-OBD` + `udsoncan`)

```sh
python3 -m pip install obd udsoncan pyserial
cargo build -p canopy-cli
python3 tools/cross_validate_3p.py
```

## Releases

Workspace crates (`canopy-proto`, `canopy-db`, `canopy-emu`, `canopy-capture`, `canopy-adapters`, `canopy-cli`) are versioned and published to [crates.io](https://crates.io) via Runnerless Release Please. See [RELEASING.md](RELEASING.md) for the release and publication workflow.

## License

Dual-licensed under either **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) or **MIT** ([LICENSE-MIT](LICENSE-MIT)) at your option.
