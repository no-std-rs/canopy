# Changelog

## [0.2.1](https://github.com/no-std-rs/canopy/compare/canopy-emu-v0.2.0...canopy-emu-v0.2.1) (2026-12-27)


### Dependencies

* Update workspace dependencies.

## [0.2.0](https://github.com/no-std-rs/canopy/compare/canopy-emu-v0.1.0...canopy-emu-v0.2.0) (2026-12-26)


### Added

* **api:** encode all verified per-car protocol quirks in library APIs ([362a34b](https://github.com/no-std-rs/canopy/commit/362a34b8ef91189f6228541976adb650b70f646a))
* **jlr:** add 4-way odometer cross-check (IPC/ECM/ABS/BCM), ATCM off-road terrain history, and VIM unlock cycles ([672beb3](https://github.com/no-std-rs/canopy/commit/672beb3dc3ba618edf0a872aaded716b504473d1))
* **jlr:** add deep LR4 forensics (ZF clutch A-E, overheat counters, VVT live, EPB wear, sleep drain, alarm & TPMS IDs) ([a27384e](https://github.com/no-std-rs/canopy/commit/a27384e382715be9ae86980e30155fff6ee739a2))
* **jlr:** add petrol AJ133/AJ126 cam VCT adaptations, fuel trims, rail target, oil volume, and misfire counters ([8d5f89e](https://github.com/no-std-rs/canopy/commit/8d5f89e37c3949fc2e897ff25c32ec46013d9616))
* **jlr:** OEM-verified L319 Discovery 4 HS-CAN telemetry, 448B CCF decoder, and emulator topology ([9e417ae](https://github.com/no-std-rs/canopy/commit/9e417aedba1ae66b2c0253cef46cf57a61e63398))
* add Toyota Prius+ A8 03 comfort customize catalog, multi-frame extended ISO-TP, and emulator support ([70a5963](https://github.com/no-std-rs/canopy/commit/70a596382e4d4596dd72b8889804d3a2d934d665))
* add generic comfort customize, 73 Leaf ZE1 settings, and Toyota 0x750 extended ISO-TP ([55b0b31](https://github.com/no-std-rs/canopy/commit/55b0b3196d7adb032dfc55991085654de0ae1d8c))
* **db,emu:** add real-hardware-verified 29-ECU Leaf ZE1 topology, LinearU32Be, and 17 new live garage signals ([53d4d2f](https://github.com/no-std-rs/canopy/commit/53d4d2f4059ec0990b8ffde4c7ec44888137d8de))

### Fixed

* **jlr,elm327:** address all 9 red-team audit bugs (STmin=20ms, BUFFER FULL rejection, signed ZF clutches, IPC 61BB 1km, CCF MY/AJ133/AJ126, GWM BMS fallback) ([b9ff964](https://github.com/no-std-rs/canopy/commit/b9ff96408e00fc8a149d0c26d98bec20434a6fa9))

### Performance

* **emu,adapters:** simplify hot paths and boost ELM327 TCP throughput ([e8572b9](https://github.com/no-std-rs/canopy/commit/e8572b9fbedd659d4c4d5fe9d1c8298901ed6721))

## [0.1.0](https://github.com/no-std-rs/canopy/compare/canopy-emu-v0.0.0...canopy-emu-v0.1.0) (2026-12-21)


### Added

* **release:** configure Runnerless Release Please and crates.io publishing ([d19351b](https://github.com/no-std-rs/canopy/commit/d19351bc77b5f963ee1b231e40acaf269f35db3f))
* **adapters,emu:** support ELM327 ATCV/ATMA passive CAN frames and LeafSpy ZE1 DIDs ([15c0b19](https://github.com/no-std-rs/canopy/commit/15c0b19d8ec0eed38fa024e38a3b5cee35cbd380))
* **emu,adapters:** ISO-TP extended addressing, Toyota A8/22 2x00 customize, and SetLink RX-ID fixes ([bb2543e](https://github.com/no-std-rs/canopy/commit/bb2543ed8c3fe482d6829e29efba705c98c9ccb7))

All notable changes to `canopy-emu` will be documented in this file.
