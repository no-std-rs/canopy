# Changelog

## [0.3.0](https://github.com/no-std-rs/canopy/compare/canopy-adapters-v0.2.0...canopy-adapters-v0.3.0) (2026-12-27)


### Added

* add #![no_std] Linux non-blocking OBD transports and Leaf ZE1 DTC DB ([#6](https://github.com/no-std-rs/canopy/issues/6)) ([2dea876](https://github.com/no-std-rs/canopy/commit/2dea876d8a7f5167ced1e9d355346b9825de4152))
* complete zero-runtime no_std async scanner, DoIP client, ELM327 echo resilience, and multi-ECU DTC scan ([#4](https://github.com/no-std-rs/canopy/issues/4)) ([d4046c6](https://github.com/no-std-rs/canopy/commit/d4046c6d3d1b51e3dbda8b1e9a100e4cd5810a32))

## [0.2.0](https://github.com/no-std-rs/canopy/compare/canopy-adapters-v0.1.0...canopy-adapters-v0.2.0) (2026-12-26)


### Added

* add zero-runtime no_std native async support ([#3](https://github.com/no-std-rs/canopy/issues/3)) ([bc1c744](https://github.com/no-std-rs/canopy/commit/bc1c744d75197ef1c77fc9d2fca732ed7f5cd3aa))
* **api:** encode all verified per-car protocol quirks in library APIs ([362a34b](https://github.com/no-std-rs/canopy/commit/362a34b8ef91189f6228541976adb650b70f646a))
* **jlr:** OEM-verified L319 Discovery 4 HS-CAN telemetry, 448B CCF decoder, and emulator topology ([9e417ae](https://github.com/no-std-rs/canopy/commit/9e417aedba1ae66b2c0253cef46cf57a61e63398))
* add Toyota Prius+ A8 03 comfort customize catalog, multi-frame extended ISO-TP, and emulator support ([70a5963](https://github.com/no-std-rs/canopy/commit/70a596382e4d4596dd72b8889804d3a2d934d665))
* add generic comfort customize, 73 Leaf ZE1 settings, and Toyota 0x750 extended ISO-TP ([55b0b31](https://github.com/no-std-rs/canopy/commit/55b0b3196d7adb032dfc55991085654de0ae1d8c))
* **db,emu:** add real-hardware-verified 29-ECU Leaf ZE1 topology, LinearU32Be, and 17 new live garage signals ([53d4d2f](https://github.com/no-std-rs/canopy/commit/53d4d2f4059ec0990b8ffde4c7ec44888137d8de))

### Fixed

* **jlr,elm327:** address all 9 red-team audit bugs (STmin=20ms, BUFFER FULL rejection, signed ZF clutches, IPC 61BB 1km, CCF MY/AJ133/AJ126, GWM BMS fallback) ([b9ff964](https://github.com/no-std-rs/canopy/commit/b9ff96408e00fc8a149d0c26d98bec20434a6fa9))
* **adapters,capture,cli:** configure explicit ELM327 ISO-TP flow control for non-standard ECU pairs ([b639bce](https://github.com/no-std-rs/canopy/commit/b639bce42e321a134836ccadeb68bd52716f240d))

### Performance

* **emu,adapters:** simplify hot paths and boost ELM327 TCP throughput ([e8572b9](https://github.com/no-std-rs/canopy/commit/e8572b9fbedd659d4c4d5fe9d1c8298901ed6721))

## [0.1.0](https://github.com/no-std-rs/canopy/compare/canopy-adapters-v0.0.0...canopy-adapters-v0.1.0) (2026-12-21)


### Added

* **release:** configure Runnerless Release Please and crates.io publishing ([d19351b](https://github.com/no-std-rs/canopy/commit/d19351bc77b5f963ee1b231e40acaf269f35db3f))
* **adapters,emu:** support ELM327 ATCV/ATMA passive CAN frames and LeafSpy ZE1 DIDs ([15c0b19](https://github.com/no-std-rs/canopy/commit/15c0b19d8ec0eed38fa024e38a3b5cee35cbd380))
* **emu,adapters:** ISO-TP extended addressing, Toyota A8/22 2x00 customize, and SetLink RX-ID fixes ([bb2543e](https://github.com/no-std-rs/canopy/commit/bb2543ed8c3fe482d6829e29efba705c98c9ccb7))

All notable changes to `canopy-adapters` will be documented in this file.
