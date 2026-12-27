# Changelog

## [0.3.0](https://github.com/no-std-rs/canopy/compare/canopy-cli-v0.2.0...canopy-cli-v0.3.0) (2026-12-27)


### Added

* complete zero-runtime no_std async scanner, DoIP client, ELM327 echo resilience, and multi-ECU DTC scan ([#4](https://github.com/no-std-rs/canopy/issues/4)) ([d4046c6](https://github.com/no-std-rs/canopy/commit/d4046c6d3d1b51e3dbda8b1e9a100e4cd5810a32))

## [0.2.0](https://github.com/no-std-rs/canopy/compare/canopy-cli-v0.1.0...canopy-cli-v0.2.0) (2026-12-26)


### Added

* **api:** encode all verified per-car protocol quirks in library APIs ([362a34b](https://github.com/no-std-rs/canopy/commit/362a34b8ef91189f6228541976adb650b70f646a))
* **jlr:** add deep LR4 forensics (ZF clutch A-E, overheat counters, VVT live, EPB wear, sleep drain, alarm & TPMS IDs) ([a27384e](https://github.com/no-std-rs/canopy/commit/a27384e382715be9ae86980e30155fff6ee739a2))
* **jlr:** add petrol AJ133/AJ126 cam VCT adaptations, fuel trims, rail target, oil volume, and misfire counters ([8d5f89e](https://github.com/no-std-rs/canopy/commit/8d5f89e37c3949fc2e897ff25c32ec46013d9616))
* **jlr:** OEM-verified L319 Discovery 4 HS-CAN telemetry, 448B CCF decoder, and emulator topology ([9e417ae](https://github.com/no-std-rs/canopy/commit/9e417aedba1ae66b2c0253cef46cf57a61e63398))
* add Toyota Prius+ A8 03 comfort customize catalog, multi-frame extended ISO-TP, and emulator support ([70a5963](https://github.com/no-std-rs/canopy/commit/70a596382e4d4596dd72b8889804d3a2d934d665))
* add generic comfort customize, 73 Leaf ZE1 settings, and Toyota 0x750 extended ISO-TP ([55b0b31](https://github.com/no-std-rs/canopy/commit/55b0b3196d7adb032dfc55991085654de0ae1d8c))

### Fixed

* **jlr,elm327:** address all 9 red-team audit bugs (STmin=20ms, BUFFER FULL rejection, signed ZF clutches, IPC 61BB 1km, CCF MY/AJ133/AJ126, GWM BMS fallback) ([b9ff964](https://github.com/no-std-rs/canopy/commit/b9ff96408e00fc8a149d0c26d98bec20434a6fa9))
* **adapters,capture,cli:** configure explicit ELM327 ISO-TP flow control for non-standard ECU pairs ([b639bce](https://github.com/no-std-rs/canopy/commit/b639bce42e321a134836ccadeb68bd52716f240d))

## [0.1.0](https://github.com/no-std-rs/canopy/compare/canopy-cli-v0.0.0...canopy-cli-v0.1.0) (2026-12-21)


### Added

* **release:** configure Runnerless Release Please and crates.io publishing ([d19351b](https://github.com/no-std-rs/canopy/commit/d19351bc77b5f963ee1b231e40acaf269f35db3f))

All notable changes to `canopy-cli` will be documented in this file.
