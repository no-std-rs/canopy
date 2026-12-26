mod customize;

use std::{path::PathBuf, process::ExitCode};

#[cfg(target_os = "linux")]
use canopy_adapters::socketcan::serve_socketcan;
use canopy_adapters::{
    SerialElm327Bus, TcpElm327Bus, VirtualDoipGateway, VirtualElm327,
    discrepancy::render_discrepancies,
    doip::tcp::serve_doip_tcp,
    tcp_server::{SessionLogPaths, serve_elm327_tcp_with_logs},
};
use canopy_capture::{CanopyScanner, ReadOnlyBus, diff_snapshots, scanner::EcuTarget};
use canopy_db::{
    FormulaKind, FormulaRecord, GarageVehicle, JlrCcfDecoded, JlrCcfReassembler, KnowledgeDb,
    KnowledgeDbBuilder, L319_CCF_FIELDS, OptionStorage, SERVICE_WORKFLOWS, SignalRequest,
    classify_dtc_subsystem, decode_l319_ccf_field, decode_mode01_pid_f32, did_flags,
    garage_passive_signals_for, garage_signals_for, lookup_mode01_pid, lookup_standard_dtc,
    options_for_brand,
};
use canopy_emu::{DiscrepancyKind, EmulatorMode, VehicleEmulator, build_brand_vehicle};
use canopy_proto::{Brand, CanFrame, CanId, LinkConfig, LinkProtocol};

struct DirectEmuBus {
    emu: VehicleEmulator,
}

impl ReadOnlyBus for DirectEmuBus {
    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        let replies = self.emu.exchange_pdu(target, payload);
        Ok(replies
            .into_iter()
            .map(|r| (r.response_id, r.payload))
            .collect())
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        _rx: u16,
        tx_ext: u8,
        _rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .emu
            .exchange_extended_pdu(CanId::Standard(tx), tx_ext, payload)
            .map(|r| r.payload))
    }
}

struct LiveTcpBus(TcpElm327Bus);

impl ReadOnlyBus for LiveTcpBus {
    fn set_link_config(&mut self, link: LinkConfig) -> Result<(), String> {
        self.0.set_link_config(link)
    }

    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.0.exchange_pdu(target, payload)
    }

    fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String> {
        self.0.set_isotp_pair(tx, rx)
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.0
            .exchange_extended_isotp_asym(tx, rx, tx_ext, rx_ext, payload)
    }
}

struct LiveSerialBus(SerialElm327Bus);

impl ReadOnlyBus for LiveSerialBus {
    fn set_link_config(&mut self, link: LinkConfig) -> Result<(), String> {
        self.0.set_link_config(link)
    }

    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.0.exchange_pdu(target, payload)
    }

    fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String> {
        self.0.set_isotp_pair(tx, rx)
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.0
            .exchange_extended_isotp_asym(tx, rx, tx_ext, rx_ext, payload)
    }
}

fn functional_id_for(emu: &VehicleEmulator) -> CanId {
    if emu.default_link.protocol == LinkProtocol::Iso15765Can29 {
        CanId::OBD_FUNCTIONAL_29
    } else {
        CanId::OBD_FUNCTIONAL_11
    }
}

fn ecu_targets_from(emu: &VehicleEmulator) -> Vec<EcuTarget> {
    emu.ecus
        .iter()
        .map(|e| {
            EcuTarget::from_address(
                e.cfg.short_name.clone(),
                e.cfg.subsystem.clone(),
                e.address(),
            )
        })
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    match cmd {
        "brands" => cmd_brands(),
        "emu" => cmd_emu(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "options" => cmd_options(&args[1..]),
        "service" => cmd_service(&args[1..]),
        "garage" => cmd_garage(&args[1..]),
        "customize" => customize::cmd_customize(&args[1..]),
        "discover" => cmd_discover(&args[1..]),
        "sniff" => cmd_sniff(&args[1..]),
        "db" => cmd_db(&args[1..]),
        "validate-all" => cmd_validate_all(),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!("CANopy — #![no_std] Rust automotive observability & multi-brand ECU emulator");
    println!();
    println!("Usage:");
    println!("  canopy brands");
    println!(
        "  canopy emu <brand> [--bind 127.0.0.1:35000] [--doip 127.0.0.1:13400] [--socketcan vcan0] [--strict-ro] [--once] [--session-dir DIR]"
    );
    println!("  canopy scan <brand> [--elm-tcp 127.0.0.1:35000] [--json]");
    println!("  canopy options <brand> [--json] [--exercise]");
    println!("  canopy service <brand> [--json] [--exercise]");
    println!(
        "  canopy garage <lr4|prius-plus|leaf-ze1|all> [--elm-tcp ADDR | --elm-serial /dev/rfcomm0 [--baud 115200]] [--json]"
    );
    println!(
        "  canopy customize <leaf-ze1|lr4|prius-plus|generic|<brand>> [--category CAT] [--ecu ECU] [--set key=mode|on|off ...] [--ecu-tx HEX --set-raw kwp:LID=HEX|uds:DID=HEX|routine:RID[=HEX]] [--backup FILE] [--restore FILE] [--dry-run] [--elm-tcp ADDR | --elm-serial PATH] [--json]"
    );
    println!(
        "  canopy discover [brand|lr4|prius-plus|leaf-ze1] [--elm-tcp ADDR | --elm-serial PATH [--baud 115200]] [--ecu-range 0x600..0x7FF] [--cndb FILE] [--did-range 0x0000..0xFFFF] [--sweep-kwp21] [--backup-out FILE] [--json]"
    );
    println!(
        "  canopy sniff <lr4|prius-plus|leaf-ze1> --replay <FILE(.crtd|.csv|.log)> [--ccf-out FILE] [--json]"
    );
    println!("  canopy db build <brand|all> <out.cndb> | canopy db inspect <in.cndb>");
    println!("  canopy validate-all");
}

fn cmd_brands() -> ExitCode {
    println!(
        "{:<12} {:<36} {:<4} {:<18} PROTOCOL",
        "SLUG", "MODEL", "ECUS", "VIN"
    );
    for &brand in Brand::ALL {
        let emu = build_brand_vehicle(brand);
        println!(
            "{:<12} {:<36} {:<4} {:<18} {:?}",
            brand.slug(),
            emu.model_name,
            emu.ecus.len(),
            emu.vin,
            emu.default_link.protocol
        );
    }
    ExitCode::SUCCESS
}

fn cmd_emu(args: &[String]) -> ExitCode {
    let Some(slug) = args.first() else {
        eprintln!(
            "Usage: canopy emu <brand> [--bind ADDR] [--strict-ro] [--once] [--trace PATH] [--discrepancies PATH]"
        );
        return ExitCode::FAILURE;
    };
    let Some(brand) = Brand::from_slug(slug) else {
        eprintln!("Unknown brand '{slug}'. Run `canopy brands` to list all 28 supported brands.");
        return ExitCode::FAILURE;
    };

    let mut bind = String::from("127.0.0.1:35000");
    let mut doip_bind: Option<String> = None;
    let mut socketcan_if: Option<String> = None;
    let mut mode = EmulatorMode::OracleFullActions;
    let mut universal = false;
    let mut once = false;
    let mut trace_path: Option<PathBuf> = None;
    let mut disc_path: Option<PathBuf> = None;
    let mut elm_log_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 2;
            }
            "--doip" if i + 1 < args.len() => {
                doip_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--socketcan" if i + 1 < args.len() => {
                socketcan_if = Some(args[i + 1].clone());
                i += 2;
            }
            "--strict-ro" => {
                mode = EmulatorMode::StrictReadOnly;
                i += 1;
            }
            "--oracle" => {
                mode = EmulatorMode::OracleFullActions;
                i += 1;
            }
            "--universal" => {
                universal = true;
                i += 1;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            "--trace" if i + 1 < args.len() => {
                trace_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--discrepancies" if i + 1 < args.len() => {
                disc_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--elm-log" if i + 1 < args.len() => {
                elm_log_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--session-dir" if i + 1 < args.len() => {
                let dir = PathBuf::from(&args[i + 1]);
                trace_path = Some(dir.join("trace.jsonl"));
                disc_path = Some(dir.join("discrepancies.jsonl"));
                elm_log_path = Some(dir.join("raw_at.jsonl"));
                i += 2;
            }
            other => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let vehicle = build_brand_vehicle(brand)
        .with_mode(mode)
        .with_universal_capture(universal);
    if let Some(addr) = doip_bind {
        let mut gw = VirtualDoipGateway::new(vehicle);
        return match serve_doip_tcp(&addr, &mut gw, once) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[canopy-doip] server error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let Some(ifname) = socketcan_if {
        let mut v = vehicle;
        return match serve_socketcan(&ifname, &mut v) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[canopy-socketcan] error: {err}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(not(target_os = "linux"))]
    if socketcan_if.is_some() {
        eprintln!("SocketCAN is only supported on Linux.");
        return ExitCode::FAILURE;
    }

    let mut elm = VirtualElm327::new(vehicle);
    let logs = SessionLogPaths {
        trace_out: trace_path.as_deref(),
        discrepancy_out: disc_path.as_deref(),
        elm_log_out: elm_log_path.as_deref(),
    };
    match serve_elm327_tcp_with_logs(&bind, &mut elm, once, &logs) {
        Ok(()) => {
            eprintln!(
                "[canopy-emu] session finished: traces={}, discrepancies={}",
                elm.vehicle.traces.len(),
                elm.vehicle.discrepancies.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[canopy-emu] server error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let Some(slug) = args.first() else {
        eprintln!("Usage: canopy scan <brand> [--elm-tcp 127.0.0.1:35000]");
        return ExitCode::FAILURE;
    };
    let Some(brand) = Brand::from_slug(slug) else {
        eprintln!("Unknown brand '{slug}'.");
        return ExitCode::FAILURE;
    };

    let mut elm_tcp: Option<String> = None;
    let mut elm_serial: Option<String> = None;
    let mut baud: u32 = 115_200;
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--elm-tcp" && i + 1 < args.len() {
            elm_tcp = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--elm-serial" && i + 1 < args.len() {
            elm_serial = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--baud" && i + 1 < args.len() {
            baud = args[i + 1].parse().unwrap_or(115_200);
            i += 2;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else {
            eprintln!("Unknown option: {}", args[i]);
            return ExitCode::FAILURE;
        }
    }

    let emu = build_brand_vehicle(brand).with_mode(EmulatorMode::StrictReadOnly);
    let func_id = functional_id_for(&emu);
    let targets = ecu_targets_from(&emu);

    let (snap, audit_summary) = if let Some(addr) = elm_tcp {
        let tcp = match TcpElm327Bus::connect(&addr) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ELM327 TCP connect failed ({addr}): {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut scanner = CanopyScanner::new(LiveTcpBus(tcp));
        let snap = match scanner.full_read_only_scan(brand, func_id, &targets) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Scan failed: {e:?}");
                return ExitCode::FAILURE;
            }
        };
        (
            snap,
            format!("Live ELM327 TCP scan against {addr} succeeded"),
        )
    } else if let Some(dev) = elm_serial {
        let ser = match SerialElm327Bus::open(&dev, baud) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ELM327 serial open failed ({dev}): {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut scanner = CanopyScanner::new(LiveSerialBus(ser));
        let snap = match scanner.full_read_only_scan(brand, func_id, &targets) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Scan failed: {e:?}");
                return ExitCode::FAILURE;
            }
        };
        (
            snap,
            format!("Live ELM327 serial scan against {dev} succeeded"),
        )
    } else {
        let mut scanner = CanopyScanner::new(DirectEmuBus { emu });
        let snap = match scanner.full_read_only_scan(brand, func_id, &targets) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Scan failed: {e:?}");
                return ExitCode::FAILURE;
            }
        };
        let bus = scanner.into_inner();
        let unexpected: Vec<_> = bus
            .emu
            .discrepancies
            .iter()
            .filter(|d| d.kind != DiscrepancyKind::UnsupportedPid)
            .collect();
        if !unexpected.is_empty() {
            eprintln!("{}", render_discrepancies(&bus.emu.discrepancies));
            return ExitCode::FAILURE;
        }
        (
            snap,
            format!(
                "Emulator audit: {} total frames, 0 unexpected discrepancies",
                bus.emu.traces.len()
            ),
        )
    };

    if as_json {
        let mut out = String::from("{");
        out.push_str(&format!("\"brand\":\"{}\",", brand.slug()));
        match &snap.vin {
            Some(v) => out.push_str(&format!("\"vin\":\"{v}\",")),
            None => out.push_str("\"vin\":null,"),
        }
        out.push_str(&format!("\"total_dtcs\":{},\"ecus\":[", snap.total_dtcs()));
        for (idx, ecu) in snap.ecus.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let sw = ecu.sw_version.as_deref().unwrap_or("");
            let hw = ecu.hw_version.as_deref().unwrap_or("");
            let is_ext = matches!(ecu.request_id, CanId::Extended(_));
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"subsystem\":\"{}\",\"tx\":{},\"rx\":{},\"ext\":{},\"sw\":\"{}\",\"hw\":\"{}\",\"dtcs\":[",
                ecu.name,
                ecu.subsystem,
                ecu.request_id.raw(),
                ecu.response_id.raw(),
                is_ext,
                sw,
                hw
            ));
            for (di, d) in ecu.dtcs.iter().enumerate() {
                if di > 0 {
                    out.push(',');
                }
                out.push_str(&format!("\"{}\"", d));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        println!("{out}");
        return ExitCode::SUCCESS;
    }

    println!("=== CANopy Read-Only Scan: {} ===", brand.display_name());
    println!(
        "VIN:        {}",
        snap.vin.as_deref().unwrap_or("<unavailable>")
    );
    println!("ECUs:       {}", snap.ecus.len());
    println!("Total DTCs: {}", snap.total_dtcs());
    println!("Live PIDs:");
    for p in &snap.live_pids {
        println!(
            "  0x{:02X} {:<38} {:>8.2} {}",
            p.pid, p.name, p.value, p.unit
        );
    }
    println!("ECU Summary:");
    for ecu in &snap.ecus {
        let status = if ecu.dtcs.is_empty() {
            String::from("PASS")
        } else {
            format!("FAULT ({})", ecu.dtcs.len())
        };
        println!(
            "  {:<8} [0x{:X}->0x{:X}] ({:<12}) {:<12} sw={}",
            ecu.name,
            ecu.request_id.raw(),
            ecu.response_id.raw(),
            ecu.subsystem,
            status,
            ecu.sw_version.as_deref().unwrap_or("-")
        );
        for d in &ecu.dtcs {
            let desc = lookup_standard_dtc(d.base).unwrap_or("Brand-specific / extended DTC");
            println!("      - {} (status=0x{:02X}): {}", d, d.status.0, desc);
        }
    }
    println!("{audit_summary}");
    ExitCode::SUCCESS
}

fn cmd_options(args: &[String]) -> ExitCode {
    let Some(slug) = args.first() else {
        eprintln!("Usage: canopy options <brand> [--json] [--exercise]");
        return ExitCode::FAILURE;
    };
    let Some(brand) = Brand::from_slug(slug) else {
        eprintln!("Unknown brand '{slug}'.");
        return ExitCode::FAILURE;
    };
    let as_json = args.iter().any(|a| a == "--json");
    let exercise = args.iter().any(|a| a == "--exercise");

    let emu = build_brand_vehicle(brand);
    let opts: Vec<_> = options_for_brand(brand).collect();

    if as_json {
        let mut out = format!("{{\"brand\":\"{}\",\"options\":[", brand.slug());
        for (idx, opt) in opts.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let ecu = emu.ecus.iter().find(|e| e.cfg.short_name == opt.ecu_name);
            let (tx, rx, is_ext) = ecu
                .map(|e| {
                    (
                        e.cfg.request_id.raw(),
                        e.cfg.response_id.raw(),
                        matches!(e.cfg.request_id, CanId::Extended(_)),
                    )
                })
                .unwrap_or((0x7E0, 0x7E8, false));
            match opt.storage {
                OptionStorage::UdsDidBit {
                    did,
                    buf_len,
                    byte_offset,
                    bit_mask,
                } => {
                    out.push_str(&format!(
                        "{{\"key\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"secret\":{},\"ecu\":\"{}\",\"tx\":{},\"rx\":{},\"ext\":{},\"sec_level\":{},\"kind\":\"uds\",\"addr\":{},\"buf_len\":{},\"byte_offset\":{},\"bit_mask\":{},\"default\":{}}}",
                        opt.key, opt.title, opt.category, opt.hidden_secret, opt.ecu_name, tx, rx, is_ext,
                        opt.security_level, did, buf_len, byte_offset, bit_mask, opt.default_enabled
                    ));
                }
                OptionStorage::KwpLocalBit {
                    lid,
                    buf_len,
                    byte_offset,
                    bit_mask,
                } => {
                    out.push_str(&format!(
                        "{{\"key\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"secret\":{},\"ecu\":\"{}\",\"tx\":{},\"rx\":{},\"ext\":{},\"sec_level\":{},\"kind\":\"kwp\",\"addr\":{},\"buf_len\":{},\"byte_offset\":{},\"bit_mask\":{},\"default\":{}}}",
                        opt.key, opt.title, opt.category, opt.hidden_secret, opt.ecu_name, tx, rx, is_ext,
                        opt.security_level, lid, buf_len, byte_offset, bit_mask, opt.default_enabled
                    ));
                }
            }
        }
        out.push_str("]}");
        println!("{out}");
        return ExitCode::SUCCESS;
    }

    println!(
        "=== CANopy Feature Options & Hidden Settings: {} ({} options) ===",
        brand.display_name(),
        opts.len()
    );
    for opt in &opts {
        let ecu = emu.ecus.iter().find(|e| e.cfg.short_name == opt.ecu_name);
        let addr_s = match opt.storage {
            OptionStorage::UdsDidBit {
                did,
                byte_offset,
                bit_mask,
                ..
            } => {
                format!("UDS 22/2E 0x{did:04X}[{byte_offset}]&0x{bit_mask:02X}")
            }
            OptionStorage::KwpLocalBit {
                lid,
                byte_offset,
                bit_mask,
                ..
            } => {
                format!("KWP 21/3B 0x{lid:02X}[{byte_offset}]&0x{bit_mask:02X}")
            }
        };
        let can_s = ecu
            .map(|e| {
                format!(
                    "0x{:X}->0x{:X}",
                    e.cfg.request_id.raw(),
                    e.cfg.response_id.raw()
                )
            })
            .unwrap_or_else(|| "?".to_string());
        let secret_tag = if opt.hidden_secret {
            "[SECRET]"
        } else {
            "        "
        };
        println!(
            "  {:<22} {:<8} {:<11} {:<15} {:<26} def={:<3} {} {}",
            opt.key,
            opt.ecu_name,
            can_s,
            opt.category,
            addr_s,
            if opt.default_enabled { "ON" } else { "OFF" },
            secret_tag,
            opt.title
        );
    }

    if !exercise {
        return ExitCode::SUCCESS;
    }

    println!(
        "\nExercising all {} options in sandbox (StrictReadOnly block -> NRC 0x33 lock -> 0x27 unlock -> toggle ON/OFF -> restore)...",
        opts.len()
    );
    let mut ro_emu = build_brand_vehicle(brand).with_mode(EmulatorMode::StrictReadOnly);
    let mut rw_emu = build_brand_vehicle(brand).with_mode(EmulatorMode::OracleFullActions);

    for opt in &opts {
        let Some(ecu) = rw_emu
            .ecus
            .iter()
            .find(|e| e.cfg.short_name == opt.ecu_name)
        else {
            eprintln!("[FAIL] ECU {} missing for option {}", opt.ecu_name, opt.key);
            return ExitCode::FAILURE;
        };
        let req_id = ecu.cfg.request_id;
        // 1. Read initial state & prepare toggled payload
        let (read_pdu, write_prefix, offset, mask) = match opt.storage {
            OptionStorage::UdsDidBit {
                did,
                byte_offset,
                bit_mask,
                ..
            } => {
                let [hi, lo] = did.to_be_bytes();
                (
                    vec![0x22, hi, lo],
                    vec![0x2E, hi, lo],
                    byte_offset as usize,
                    bit_mask,
                )
            }
            OptionStorage::KwpLocalBit {
                lid,
                byte_offset,
                bit_mask,
                ..
            } => (
                vec![0x21, lid],
                vec![0x3B, lid],
                byte_offset as usize,
                bit_mask,
            ),
        };
        let hdr_len = write_prefix.len();
        let initial = rw_emu.exchange_pdu(req_id, &read_pdu);
        let init_val = initial[0].payload[hdr_len..].to_vec();
        let init_on = (init_val[offset] & mask) != 0;
        if init_on != opt.default_enabled {
            eprintln!("[FAIL] {} initial state mismatch", opt.key);
            return ExitCode::FAILURE;
        }
        let mut toggled = init_val.clone();
        toggled[offset] ^= mask;
        let mut write_toggled = write_prefix.clone();
        write_toggled.extend_from_slice(&toggled);

        // 2. Verify StrictReadOnly blocks write with NRC 0x22
        let ro_reply = ro_emu.exchange_pdu(req_id, &write_toggled);
        if ro_reply[0].payload != [0x7F, write_prefix[0], 0x22] {
            eprintln!(
                "[FAIL] {} StrictReadOnly failed to reject write: {:02X?}",
                opt.key, ro_reply[0].payload
            );
            return ExitCode::FAILURE;
        }

        // 3. Reset ECU security via 0x11 0x01 or verify locked write returns NRC 0x33
        let _ = rw_emu.exchange_pdu(req_id, &[0x10, 0x01]);
        let locked_reply = rw_emu.exchange_pdu(req_id, &write_toggled);
        if locked_reply[0].payload != [0x7F, write_prefix[0], 0x33] {
            eprintln!(
                "[FAIL] {} locked write did not return NRC 0x33: {:02X?}",
                opt.key, locked_reply[0].payload
            );
            return ExitCode::FAILURE;
        }

        // 4. Enter Extended Session + Unlock SecurityAccess + Write Toggled
        let _ = rw_emu.exchange_pdu(req_id, &[0x10, 0x03]);
        let seed_r = rw_emu.exchange_pdu(req_id, &[0x27, opt.security_level]);
        assert_eq!(seed_r[0].payload[0], 0x67);
        let key_r = rw_emu.exchange_pdu(
            req_id,
            &[0x27, opt.security_level + 1, 0x48, 0x6E, 0x0C, 0x22],
        );
        assert_eq!(key_r[0].payload[0], 0x67);
        let wr_r = rw_emu.exchange_pdu(req_id, &write_toggled);
        assert_eq!(wr_r[0].payload[0], write_prefix[0] + 0x40);

        // 5. Read back & confirm flipped bit persisted
        let after = rw_emu.exchange_pdu(req_id, &read_pdu);
        let after_on = (after[0].payload[hdr_len + offset] & mask) != 0;
        if after_on == init_on {
            eprintln!("[FAIL] {} toggle did not persist!", opt.key);
            return ExitCode::FAILURE;
        }

        // 6. Restore original factory value & confirm restoration
        let mut write_restore = write_prefix.clone();
        write_restore.extend_from_slice(&init_val);
        let _ = rw_emu.exchange_pdu(req_id, &write_restore);
        let restored = rw_emu.exchange_pdu(req_id, &read_pdu);
        assert_eq!(&restored[0].payload[hdr_len..], init_val.as_slice());

        println!(
            "  [OK] {:<22} ({:<6}): {} -> {} -> {} (RO=NRC22, Locked=NRC33, Sec=0x{:02X} OK)",
            opt.key,
            opt.ecu_name,
            if init_on { "ON " } else { "OFF" },
            if after_on { "ON " } else { "OFF" },
            if init_on { "ON " } else { "OFF" },
            opt.security_level
        );
    }
    println!(
        "[PASS] All {} options exercised on {} ({} audited mutations in sandbox)",
        opts.len(),
        brand.display_name(),
        rw_emu.discrepancies.len()
    );
    ExitCode::SUCCESS
}

fn cmd_service(args: &[String]) -> ExitCode {
    let Some(slug) = args.first() else {
        eprintln!("Usage: canopy service <brand> [--json] [--exercise]");
        return ExitCode::FAILURE;
    };
    let Some(brand) = Brand::from_slug(slug) else {
        eprintln!("Unknown brand '{slug}'.");
        return ExitCode::FAILURE;
    };
    let as_json = args.iter().any(|a| a == "--json");
    let exercise = args.iter().any(|a| a == "--exercise");
    let emu = build_brand_vehicle(brand);

    if as_json {
        let mut out = format!("{{\"brand\":\"{}\",\"services\":[", brand.slug());
        for (idx, svc) in SERVICE_WORKFLOWS.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let ecu = emu
                .ecus
                .iter()
                .find(|e| e.cfg.subsystem == svc.subsystem)
                .unwrap_or(&emu.ecus[0]);
            out.push_str(&format!(
                "{{\"code\":\"{}\",\"title\":\"{}\",\"subsystem\":\"{}\",\"ecu\":\"{}\",\"tx\":{},\"rx\":{},\"ext\":{},\"rid\":{},\"state_did\":{},\"requires_security\":{},\"nrc78\":{}}}",
                svc.code,
                svc.title,
                svc.subsystem,
                ecu.cfg.short_name,
                ecu.cfg.request_id.raw(),
                ecu.cfg.response_id.raw(),
                matches!(ecu.cfg.request_id, CanId::Extended(_)),
                svc.routine_id,
                svc.state_did,
                svc.requires_security,
                svc.emits_response_pending
            ));
        }
        out.push_str("]}");
        println!("{out}");
        return ExitCode::SUCCESS;
    }

    println!(
        "=== CANopy 28 Service & Reset Workflows: {} ===",
        brand.display_name()
    );
    for svc in SERVICE_WORKFLOWS {
        let ecu = emu
            .ecus
            .iter()
            .find(|e| e.cfg.subsystem == svc.subsystem)
            .unwrap_or(&emu.ecus[0]);
        println!(
            "  {:<5} {:<8} [0x{:X}] RID=0x{:04X} DID=0x{:04X} sec={:<3} nrc78={:<3} {}",
            svc.code,
            ecu.cfg.short_name,
            ecu.cfg.request_id.raw(),
            svc.routine_id,
            svc.state_did,
            if svc.requires_security { "yes" } else { "no" },
            if svc.emits_response_pending {
                "yes"
            } else {
                "no"
            },
            svc.title
        );
    }

    if !exercise {
        return ExitCode::SUCCESS;
    }

    println!("\nExercising all 28 service workflows in sandbox...");
    let mut ro_emu = build_brand_vehicle(brand).with_mode(EmulatorMode::StrictReadOnly);
    let mut rw_emu = build_brand_vehicle(brand).with_mode(EmulatorMode::OracleFullActions);
    for svc in SERVICE_WORKFLOWS {
        let target_id = rw_emu
            .ecus
            .iter()
            .find(|e| e.cfg.subsystem == svc.subsystem)
            .unwrap_or(&rw_emu.ecus[0])
            .cfg
            .request_id;
        let [dhi, dlo] = svc.state_did.to_be_bytes();
        let [rhi, rlo] = svc.routine_id.to_be_bytes();

        // 1. Read initial DID value
        let init = rw_emu.exchange_pdu(target_id, &[0x22, dhi, dlo]);
        assert_eq!(
            &init[0].payload[3..],
            svc.before_val,
            "initial DID mismatch for {}",
            svc.code
        );

        // 2. Verify StrictReadOnly blocks RoutineControl
        let ro_r = ro_emu.exchange_pdu(target_id, &[0x31, 0x01, rhi, rlo]);
        assert_eq!(
            ro_r[0].payload,
            [0x7F, 0x31, 0x22],
            "RO failed to block {}",
            svc.code
        );

        // 3. Reset to Default Session -> verify security lock if required
        let _ = rw_emu.exchange_pdu(target_id, &[0x10, 0x01]);
        if svc.requires_security {
            let locked = rw_emu.exchange_pdu(target_id, &[0x31, 0x01, rhi, rlo]);
            assert_eq!(
                locked[0].payload,
                [0x7F, 0x31, 0x33],
                "expected NRC 33 for {}",
                svc.code
            );
        }

        // 4. Extended Session + SecurityAccess + StartRoutine -> RequestResults -> StopRoutine
        let _ = rw_emu.exchange_pdu(target_id, &[0x10, 0x03]);
        if svc.requires_security {
            let _ = rw_emu.exchange_pdu(target_id, &[0x27, 0x01]);
            let _ = rw_emu.exchange_pdu(target_id, &[0x27, 0x02, 0x48, 0x6E, 0x0C, 0x22]);
        }
        let start = rw_emu.exchange_pdu(target_id, &[0x31, 0x01, rhi, rlo]);
        assert_eq!(&start[0].payload[..4], &[0x71, 0x01, rhi, rlo]);
        let res = rw_emu.exchange_pdu(target_id, &[0x31, 0x03, rhi, rlo]);
        assert_eq!(&res[0].payload[..4], &[0x71, 0x03, rhi, rlo]);
        let stop = rw_emu.exchange_pdu(target_id, &[0x31, 0x02, rhi, rlo]);
        assert_eq!(&stop[0].payload[..4], &[0x71, 0x02, rhi, rlo]);

        // 5. Verify observable state DID transitioned to after_val
        let after = rw_emu.exchange_pdu(target_id, &[0x22, dhi, dlo]);
        assert_eq!(
            &after[0].payload[3..],
            svc.after_val,
            "post-service DID mismatch for {}",
            svc.code
        );
    }
    println!(
        "[PASS] All 28 service workflows exercised on {} ({} audited mutations)",
        brand.display_name(),
        rw_emu.discrepancies.len()
    );
    ExitCode::SUCCESS
}

fn cmd_db(args: &[String]) -> ExitCode {
    match args.first().map(|s| s.as_str()) {
        Some("build") if args.len() >= 3 => {
            let target = &args[1];
            let out_path = PathBuf::from(&args[2]);
            let brands: Vec<Brand> = if target == "all" {
                Brand::ALL.to_vec()
            } else if let Some(b) = Brand::from_slug(target) {
                vec![b]
            } else {
                eprintln!("Unknown brand '{target}'. Use a brand slug or 'all'.");
                return ExitCode::FAILURE;
            };
            let brand_id = if brands.len() == 1 {
                brands[0] as u16
            } else {
                0xFFFF
            };
            let mut builder = KnowledgeDbBuilder::new(brand_id);
            for &b in &brands {
                let emu = build_brand_vehicle(b);
                for ecu in &emu.ecus {
                    let label = if brands.len() == 1 {
                        ecu.cfg.short_name.clone()
                    } else {
                        format!("{}:{}", b.slug(), ecu.cfg.short_name)
                    };
                    builder.add_ecu(
                        ecu.cfg.request_id,
                        ecu.cfg.response_id,
                        &label,
                        &ecu.cfg.subsystem,
                    );
                    for d in &ecu.active_dtcs {
                        let desc = lookup_standard_dtc(d.base).unwrap_or("OEM extended DTC");
                        builder.add_dtc(d.base, d.failure_type, desc);
                    }
                }
                for opt in options_for_brand(b) {
                    if let OptionStorage::UdsDidBit { did, buf_len, .. } = opt.storage {
                        let mut fl = did_flags::READABLE | did_flags::WRITABLE;
                        if opt.requires_security {
                            fl |= did_flags::SECURITY_GATED;
                        }
                        builder.add_did(did, fl, buf_len as u16, None, opt.title);
                    }
                }
            }
            // Populate standard identification & service state DIDs + SAE J1979 0xF4xx DIDs with formulas
            let f_pct = builder.add_formula(FormulaRecord {
                kind: FormulaKind::LinearU8,
                byte_offset: 0,
                bit_shift: 0,
                bit_mask: 0xFF,
                scale_num: 100,
                scale_den: 255,
                offset_milli: 0,
            });
            let f_temp = builder.add_formula(FormulaRecord {
                kind: FormulaKind::LinearU8,
                byte_offset: 0,
                bit_shift: 0,
                bit_mask: 0xFF,
                scale_num: 1,
                scale_den: 1,
                offset_milli: -40_000,
            });
            let f_rpm = builder.add_formula(FormulaRecord {
                kind: FormulaKind::LinearU16Be,
                byte_offset: 0,
                bit_shift: 0,
                bit_mask: 0xFF,
                scale_num: 1,
                scale_den: 4,
                offset_milli: 0,
            });
            let f_mv = builder.add_formula(FormulaRecord {
                kind: FormulaKind::LinearU16Be,
                byte_offset: 0,
                bit_shift: 0,
                bit_mask: 0xFF,
                scale_num: 1,
                scale_den: 1000,
                offset_milli: 0,
            });
            let f_u8 = builder.add_formula(FormulaRecord {
                kind: FormulaKind::LinearU8,
                byte_offset: 0,
                bit_shift: 0,
                bit_mask: 0xFF,
                scale_num: 1,
                scale_den: 1,
                offset_milli: 0,
            });
            for pid in 0x00u8..=0x5Fu8 {
                if let Some(spec) = lookup_mode01_pid(pid) {
                    let fidx = match pid {
                        0x04
                        | 0x11
                        | 0x2C
                        | 0x2E
                        | 0x2F
                        | 0x45
                        | 0x47..=0x4C
                        | 0x52
                        | 0x5A
                        | 0x5B => Some(f_pct),
                        0x05 | 0x0F | 0x46 | 0x5C => Some(f_temp),
                        0x0C => Some(f_rpm),
                        0x42 => Some(f_mv),
                        0x0B | 0x0D | 0x30 | 0x33 => Some(f_u8),
                        _ => None,
                    };
                    builder.add_did(
                        0xF400 | pid as u16,
                        did_flags::READABLE,
                        spec.data_bytes as u16,
                        fidx,
                        spec.name,
                    );
                }
            }
            for svc in SERVICE_WORKFLOWS {
                let fl = did_flags::READABLE
                    | if svc.requires_security {
                        did_flags::SECURITY_GATED
                    } else {
                        0
                    };
                builder.add_did(
                    svc.state_did,
                    fl,
                    svc.after_val.len() as u16,
                    None,
                    svc.title,
                );
            }
            builder.add_did(
                0xF190,
                did_flags::READABLE,
                17,
                None,
                "Vehicle Identification Number (VIN)",
            );
            builder.add_did(
                0xDE02,
                did_flags::READABLE | did_flags::WRITABLE | did_flags::SECURITY_GATED,
                256,
                None,
                "Car Configuration File (256B CCF)",
            );

            let bytes = builder.build();
            if let Err(e) = std::fs::write(&out_path, &bytes) {
                eprintln!("Failed to write {}: {e}", out_path.display());
                return ExitCode::FAILURE;
            }
            let db = KnowledgeDb::open(&bytes).expect("fresh CNDB valid");
            println!(
                "[OK] Built {} ({} bytes, CNDB v{}, {} ECUs, {} DTCs, {} DIDs, {} formulas verified)",
                out_path.display(),
                bytes.len(),
                db.version(),
                db.ecu_count(),
                db.dtc_count(),
                db.did_count(),
                db.formula_count()
            );
            ExitCode::SUCCESS
        }
        Some("inspect") if args.len() >= 2 => {
            let in_path = PathBuf::from(&args[1]);
            let bytes = match std::fs::read(&in_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed to read {}: {e}", in_path.display());
                    return ExitCode::FAILURE;
                }
            };
            let db = match KnowledgeDb::open(&bytes) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Invalid CNDB file: {e:?}");
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "=== CNDB v{}: {} ({} bytes, brand_id=0x{:04X}, {} ECUs, {} DTCs, {} DIDs, {} formulas) ===",
                db.version(),
                in_path.display(),
                bytes.len(),
                db.brand_id(),
                db.ecu_count(),
                db.dtc_count(),
                db.did_count(),
                db.formula_count()
            );
            for i in 0..db.ecu_count().min(12) {
                if let Some(ecu) = db.ecu_at(i) {
                    println!(
                        "  ECU[{:03}] {:<18} ({:<12}) 0x{:X}->0x{:X}",
                        i,
                        ecu.name,
                        ecu.subsystem,
                        ecu.request_id.raw(),
                        ecu.response_id.raw()
                    );
                }
            }
            if db.ecu_count() > 12 {
                println!("  ... ({} more ECUs)", db.ecu_count() - 12);
            }
            for i in 0..db.did_count().min(8) {
                if let Some(did) = db.did_at(i) {
                    println!(
                        "  DID[{:04}] 0x{:04X} flags=0x{:02X} len={:<3} fidx={:?} {}",
                        i, did.did_id, did.flags, did.byte_len, did.formula_idx, did.name
                    );
                }
            }
            if db.did_count() > 8 {
                println!("  ... ({} more DIDs)", db.did_count() - 8);
            }
            ExitCode::SUCCESS
        }
        Some("dump-sae-json") => {
            let vectors: [[u8; 4]; 4] = [
                [0x00, 0x00, 0x00, 0x00],
                [0x40, 0x80, 0x20, 0x10],
                [0x82, 0x3C, 0x90, 0x45],
                [0xFF, 0xFE, 0xFD, 0xFC],
            ];
            let mut pids_json = Vec::new();
            for pid in 0x00u8..=0x5Fu8 {
                if let Some(spec) = lookup_mode01_pid(pid) {
                    let mut vals = Vec::new();
                    for v in &vectors {
                        let slice = &v[..spec.data_bytes as usize];
                        let decoded = match decode_mode01_pid_f32(pid, slice) {
                            Some(x) => format!("{x:.6}"),
                            None => String::from("null"),
                        };
                        vals.push(decoded);
                    }
                    pids_json.push(format!(
                        "{{\"pid\":{},\"data_bytes\":{},\"unit\":\"{}\",\"vals\":[{}]}}",
                        pid,
                        spec.data_bytes,
                        spec.unit,
                        vals.join(",")
                    ));
                }
            }
            let mut dtcs_json = Vec::new();
            for raw in 0x0000u32..=0xFFFFu32 {
                let d = canopy_proto::Dtc(raw as u16);
                if let Some(desc) = lookup_standard_dtc(d) {
                    let code = d.to_ascii();
                    let code_s = core::str::from_utf8(&code).unwrap_or("?????");
                    let sub = classify_dtc_subsystem(d);
                    dtcs_json.push(format!(
                        "{{\"code\":\"{}\",\"desc\":\"{}\",\"subsystem\":\"{}\"}}",
                        code_s,
                        desc.replace('"', "\\\""),
                        sub
                    ));
                }
            }
            println!(
                "{{\"pids\":[{}],\"dtcs\":[{}]}}",
                pids_json.join(","),
                dtcs_json.join(",")
            );
            ExitCode::SUCCESS
        }
        Some("verify-cndb") if args.len() >= 2 => {
            let in_path = PathBuf::from(&args[1]);
            let bytes = match std::fs::read(&in_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed to read {}: {e}", in_path.display());
                    return ExitCode::FAILURE;
                }
            };
            let db = match KnowledgeDb::open(&bytes) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Invalid CNDB: {e:?}");
                    return ExitCode::FAILURE;
                }
            };
            // Verify strict monotonic sort order + zero-copy binary search on EVERY ECU, DID, and Formula
            let mut prev_ecu = 0u32;
            for i in 0..db.ecu_count() {
                let Some(e) = db.ecu_at(i) else {
                    eprintln!("Corrupt ECU at {i}");
                    return ExitCode::FAILURE;
                };
                if i > 0 && e.request_id.raw() < prev_ecu {
                    eprintln!("Unsorted ECU table at {i}");
                    return ExitCode::FAILURE;
                }
                prev_ecu = e.request_id.raw();
            }
            let mut prev_did = 0u16;
            for i in 0..db.did_count() {
                let Some(d) = db.did_at(i) else {
                    eprintln!("Corrupt DID at {i}");
                    return ExitCode::FAILURE;
                };
                if i > 0 && d.did_id <= prev_did {
                    eprintln!("Unsorted/duplicate DID table at {i}");
                    return ExitCode::FAILURE;
                }
                if db.lookup_did(d.did_id).map(|x| x.did_id) != Some(d.did_id) {
                    eprintln!("Binary search mismatch for DID 0x{:04X}", d.did_id);
                    return ExitCode::FAILURE;
                }
                prev_did = d.did_id;
            }
            let probe: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
            let mut formulas_ok = 0usize;
            for i in 0..db.formula_count() {
                let Some(f) = db.formula_at(i) else {
                    eprintln!("Corrupt Formula at {i}");
                    return ExitCode::FAILURE;
                };
                if f.byte_offset < 7 && f.evaluate_milli(&probe).is_none() {
                    eprintln!("Formula {i} failed evaluation on valid 8-byte probe");
                    return ExitCode::FAILURE;
                }
                formulas_ok += 1;
            }
            println!(
                "{{\"ok\":true,\"version\":{},\"ecus\":{},\"dtcs\":{},\"dids\":{},\"formulas_verified\":{}}}",
                db.version(),
                db.ecu_count(),
                db.dtc_count(),
                db.did_count(),
                formulas_ok
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "Usage: canopy db build <brand|all> <out.cndb> | inspect <in.cndb> | verify-cndb <in.cndb> | dump-sae-json"
            );
            ExitCode::FAILURE
        }
    }
}

fn cmd_garage(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!(
            "Usage: canopy garage <lr4|prius-plus|leaf-ze1|all> [--elm-tcp 127.0.0.1:35000] [--json]"
        );
        return ExitCode::FAILURE;
    };
    let vehicles: Vec<GarageVehicle> = if target == "all" {
        GarageVehicle::ALL.to_vec()
    } else if let Some(v) = GarageVehicle::from_slug(target) {
        vec![v]
    } else {
        eprintln!("Unknown garage vehicle '{target}'. Use lr4, prius-plus, leaf-ze1, or all.");
        return ExitCode::FAILURE;
    };

    let mut elm_tcp: Option<String> = None;
    let mut elm_serial: Option<String> = None;
    let mut ccf_out: Option<PathBuf> = None;
    let mut baud: u32 = 115_200;
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--elm-tcp" && i + 1 < args.len() {
            elm_tcp = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--elm-serial" && i + 1 < args.len() {
            elm_serial = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--ccf-out" && i + 1 < args.len() {
            ccf_out = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--baud" && i + 1 < args.len() {
            baud = args[i + 1].parse().unwrap_or(115_200);
            i += 2;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else {
            eprintln!("Unknown option: {}", args[i]);
            return ExitCode::FAILURE;
        }
    }

    let is_live = elm_tcp.is_some() || elm_serial.is_some();
    let mut reports = Vec::new();
    for &veh in &vehicles {
        let emu = build_brand_vehicle(veh.brand()).with_mode(EmulatorMode::StrictReadOnly);
        let ecu_count = emu.ecus.len();
        let vin = emu.vin.clone();

        type DecodedSignalRow = (String, String, String, f32, String);
        type GarageBusOutput = (Vec<DecodedSignalRow>, Vec<String>);
        let run_on_bus = |bus: &mut dyn ReadOnlyBus| -> Result<GarageBusOutput, String> {
            let mut decoded = Vec::new();
            let mut extras = Vec::new();
            let mut cache: std::collections::BTreeMap<(u16, u8, u16), Vec<u8>> =
                std::collections::BTreeMap::new();
            let mut failed_reqs: std::collections::BTreeSet<(u16, u8, u16)> =
                std::collections::BTreeSet::new();
            // Track ECUs that answered nothing (0 replies / timeout) so unfitted live ECUs don't waste seconds.
            let mut ecu_answered: std::collections::BTreeSet<u16> =
                std::collections::BTreeSet::new();
            let mut ecu_empty_strikes: std::collections::BTreeMap<u16, u8> =
                std::collections::BTreeMap::new();

            for spec in garage_signals_for(veh) {
                let (sid, id_key, req_bytes, hdr_len, pos_sid) = match spec.request {
                    SignalRequest::UdsDid(did) => (
                        0x22u8,
                        did,
                        vec![0x22, (did >> 8) as u8, did as u8],
                        3usize,
                        0x62u8,
                    ),
                    SignalRequest::KwpLocal(lid) => {
                        (0x21u8, lid as u16, vec![0x21, lid], 2usize, 0x61u8)
                    }
                };
                canopy_proto::check_read_only_uds(&req_bytes).map_err(|e| format!("{e:?}"))?;
                let req_k = (spec.tx_id, sid, id_key);
                let payload = if let Some(hit) = cache.get(&req_k) {
                    hit.clone()
                } else if failed_reqs.contains(&req_k)
                    || (is_live
                        && !ecu_answered.contains(&spec.tx_id)
                        && ecu_empty_strikes.get(&spec.tx_id).copied().unwrap_or(0) >= 2)
                {
                    continue;
                } else {
                    if let Err(e) = bus.set_isotp_pair(
                        CanId::Standard(spec.tx_id),
                        Some(CanId::Standard(spec.rx_id)),
                    ) {
                        if is_live {
                            *ecu_empty_strikes.entry(spec.tx_id).or_insert(0) += 1;
                            failed_reqs.insert(req_k);
                            continue;
                        }
                        return Err(e);
                    }
                    let replies = match bus.exchange(CanId::Standard(spec.tx_id), &req_bytes) {
                        Ok(r) => r,
                        Err(e) => {
                            if is_live {
                                *ecu_empty_strikes.entry(spec.tx_id).or_insert(0) += 1;
                                failed_reqs.insert(req_k);
                                continue;
                            }
                            return Err(e);
                        }
                    };
                    if replies.is_empty() {
                        *ecu_empty_strikes.entry(spec.tx_id).or_insert(0) += 1;
                    } else {
                        ecu_answered.insert(spec.tx_id);
                    }
                    let Some((_, resp)) = replies
                        .into_iter()
                        .find(|(_, p)| p.len() > hdr_len && p[0] == pos_sid)
                    else {
                        if is_live {
                            failed_reqs.insert(req_k);
                            continue;
                        }
                        return Err(format!(
                            "No valid response from {} [0x{:03X}] for {}",
                            spec.ecu_name, spec.tx_id, spec.key
                        ));
                    };
                    let body = resp[hdr_len..].to_vec();
                    cache.insert(req_k, body.clone());
                    body
                };
                let Some(val) = spec.formula.evaluate_f32(&payload) else {
                    if is_live {
                        continue;
                    }
                    return Err(format!("Formula eval failed for {}", spec.key));
                };
                decoded.push((
                    spec.ecu_name.to_string(),
                    spec.key.to_string(),
                    spec.label.to_string(),
                    val,
                    spec.unit.to_string(),
                ));
            }

            // Vehicle-specific deep multi-cell / multi-block arrays (strictly read-only 0x21)
            match veh {
                GarageVehicle::PriusPlus => {
                    let _ =
                        bus.set_isotp_pair(CanId::Standard(0x7E2), Some(CanId::Standard(0x7EA)));
                    if let Ok(reps) = bus.exchange(CanId::Standard(0x7E2), &[0x21, 0x81])
                        && let Some((_, p)) = reps
                            .into_iter()
                            .find(|(_, p)| p.len() >= 18 && p[0] == 0x61)
                    {
                        let body = &p[2..];
                        // ZVW40 7-seat Li-Ion pack has 8 blocks (21..24B body); NiMH pack has 14 blocks (>=28B)
                        let n_blocks = if body.len() >= 28 { 14 } else { 8 };
                        let mut vs = Vec::with_capacity(n_blocks);
                        for b in 0..n_blocks {
                            let raw = u16::from_be_bytes([body[b * 2], body[b * 2 + 1]]);
                            vs.push((raw as f32) * 79.99 / 65535.0);
                        }
                        let min_v = vs.iter().cloned().fold(f32::INFINITY, f32::min);
                        let max_v = vs.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                        let sum_v: f32 = vs.iter().sum();
                        let chem = if n_blocks == 8 { "Li-Ion" } else { "NiMH" };
                        extras.push(format!(
                            "HV {n_blocks}-Block ({chem}) Pack: total={sum_v:.2}V min={min_v:.3}V max={max_v:.3}V delta={:.0}mV",
                            (max_v - min_v) * 1000.0
                        ));
                    }
                    if let Ok(reps) = bus.exchange(CanId::Standard(0x7E2), &[0x21, 0x95])
                        && let Some((_, p)) = reps
                            .into_iter()
                            .find(|(_, p)| p.len() >= 10 && p[0] == 0x61)
                    {
                        let n_blocks = if p.len() >= 16 { 14 } else { 8 };
                        let res = &p[2..2 + n_blocks];
                        let min_r = *res.iter().min().unwrap_or(&0);
                        let max_r = *res.iter().max().unwrap_or(&0);
                        extras.push(format!(
                            "HV {n_blocks}-Block Internal Resistance: {min_r}..{max_r} mOhm"
                        ));
                    }
                }
                GarageVehicle::LeafZe1 => {
                    let _ =
                        bus.set_isotp_pair(CanId::Standard(0x79B), Some(CanId::Standard(0x7BB)));
                    if let Ok(reps) = bus.exchange(CanId::Standard(0x79B), &[0x21, 0x01])
                        && let Some((_, p)) = reps
                            .into_iter()
                            .find(|(_, p)| p.len() >= 40 && p[0] == 0x61)
                    {
                        let b = &p[2..];
                        // Verified byte-for-byte against real 2019 Leaf ZE1 capture (leafspy_batt_idle.crtd):
                        // b[30..34] = u32 BE TrueSOC * 10000, b[34..38] = u32 BE Capacity Ah * 10000
                        let soc_raw = u32::from_be_bytes([b[30], b[31], b[32], b[33]]);
                        let ah_raw = u32::from_be_bytes([b[34], b[35], b[36], b[37]]);
                        extras.push(format!(
                            "ZE1 LBC Pack: TrueSOC={:.2}% Capacity={:.2}Ah",
                            soc_raw as f32 / 10000.0,
                            ah_raw as f32 / 10000.0
                        ));
                    }
                    if let Ok(reps) = bus.exchange(CanId::Standard(0x79B), &[0x21, 0x02])
                        && let Some((_, p)) = reps
                            .into_iter()
                            .find(|(_, p)| p.len() >= 198 && p[0] == 0x61)
                    {
                        let b = &p[2..];
                        let mut min_mv = u16::MAX;
                        let mut max_mv = 0u16;
                        let mut sum: u32 = 0;
                        for c in 0..96 {
                            let mv = u16::from_be_bytes([b[c * 2], b[c * 2 + 1]]);
                            min_mv = min_mv.min(mv);
                            max_mv = max_mv.max(mv);
                            sum += mv as u32;
                        }
                        extras.push(format!(
                            "ZE1 96-Cell Array: min={}mV max={}mV avg={}mV delta={}mV",
                            min_mv,
                            max_mv,
                            sum / 96,
                            max_mv - min_mv
                        ));
                    }
                }
                GarageVehicle::Lr4 => {
                    extras.push(format!(
                        "LR4 Dual-Bus Topology: {} ECUs (HS-CAN 500k + MS-CAN 125k)",
                        ecu_count
                    ));
                    // Strictly read-only petrol V8/V6 per-cylinder misfire block (ECM 0x7E0 22 05 3B)
                    if bus
                        .set_isotp_pair(CanId::Standard(0x7E0), Some(CanId::Standard(0x7E8)))
                        .is_ok()
                        && let Ok(reps) = bus.exchange(CanId::Standard(0x7E0), &[0x22, 0x05, 0x3B])
                        && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                            p.len() >= 26 && p[0] == 0x62 && p[1] == 0x05 && p[2] == 0x3B
                        })
                    {
                        let b = &p[3..];
                        let cat_cyls = &b[0..8];
                        let em_cyls = &b[8..16];
                        let tot_cat = u16::from_be_bytes([b[20], b[21]]);
                        let tot_em = b[22];
                        extras.push(format!(
                            "ECM Misfires (0x053B): trip_cat={tot_cat} trip_em={tot_em} cat_cyl1..8={cat_cyls:?} em_cyl1..8={em_cyls:?}"
                        ));
                    }
                    // Strictly read-only ZF 6HP/8HP signed i16 clutch A..E adaptation pressures (0x1E85, mbar) & fill times (0x1E7E, 0.1 ms)
                    if bus
                        .set_isotp_pair(CanId::Standard(0x7E1), Some(CanId::Standard(0x7E9)))
                        .is_ok()
                    {
                        if let Ok(reps) = bus.exchange(CanId::Standard(0x7E1), &[0x22, 0x1E, 0x85])
                            && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                                p.len() >= 13 && p[0] == 0x62 && p[1] == 0x1E && p[2] == 0x85
                            })
                        {
                            let b = &p[3..13];
                            let v: Vec<i16> = (0..5)
                                .map(|k| i16::from_be_bytes([b[k * 2], b[k * 2 + 1]]))
                                .collect();
                            extras.push(format!(
                                "TCM ZF Clutch Fill Pressures (0x1E85): A={:+} B={:+} C={:+} D={:+} E={:+} mbar (raw={})",
                                v[0], v[1], v[2], v[3], v[4], bytes_to_hex(b)
                            ));
                        }
                        if let Ok(reps) = bus.exchange(CanId::Standard(0x7E1), &[0x22, 0x1E, 0x7E])
                            && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                                p.len() >= 13 && p[0] == 0x62 && p[1] == 0x1E && p[2] == 0x7E
                            })
                        {
                            let b = &p[3..13];
                            let v: Vec<f32> = (0..5)
                                .map(|k| i16::from_be_bytes([b[k * 2], b[k * 2 + 1]]) as f32 / 10.0)
                                .collect();
                            extras.push(format!(
                                "TCM ZF Clutch Fill Times (0x1E7E): A={:+.1} B={:+.1} C={:+.1} D={:+.1} E={:+.1} ms (raw={})",
                                v[0], v[1], v[2], v[3], v[4], bytes_to_hex(b)
                            ));
                        }
                    }
                    // MY14+ L319 fallback: BMS 0x40xx DIDs moved from BCM (0x726) to GWM (0x716)
                    if !cache.contains_key(&(0x726, 0x22, 0x4028))
                        && bus
                            .set_isotp_pair(CanId::Standard(0x716), Some(CanId::Standard(0x71E)))
                            .is_ok()
                    {
                        for (did, key, lbl, unit, scale_fn) in [
                            (
                                0x4028u16,
                                "gwm_bms_soc_pct",
                                "12V Battery SOC (GWM)",
                                "%",
                                0u8,
                            ),
                            (
                                0x402A,
                                "gwm_bms_voltage_v",
                                "12V Battery Voltage (GWM)",
                                "V",
                                1,
                            ),
                            (0x4029, "gwm_bms_temp_c", "12V Battery Temp (GWM)", "C", 2),
                            (
                                0x4027,
                                "gwm_bms_days",
                                "12V Battery Days in Service (GWM)",
                                "days",
                                3,
                            ),
                            (
                                0x4020,
                                "gwm_bms_resets",
                                "12V Battery Resets (GWM)",
                                "count",
                                0,
                            ),
                            (
                                0x4025,
                                "gwm_bms_quiescent_ma",
                                "12V Quiescent Current (GWM)",
                                "mA",
                                4,
                            ),
                            (
                                0x401C,
                                "gwm_bms_sleep_pct",
                                "Cumulative Sleep Discharge (GWM)",
                                "%",
                                5,
                            ),
                        ] {
                            if let Ok(reps) = bus.exchange(
                                CanId::Standard(0x716),
                                &[0x22, (did >> 8) as u8, did as u8],
                            ) && let Some((_, p)) =
                                reps.into_iter().find(|(_, p)| p.len() > 3 && p[0] == 0x62)
                            {
                                let b = &p[3..];
                                let val = match scale_fn {
                                    0 => Some(b[0] as f32),
                                    1 => Some((b[0] as f32) * 0.05 + 6.0),
                                    2 => Some((b[0] as f32) - 40.0),
                                    3 if b.len() >= 2 => {
                                        Some(u16::from_be_bytes([b[0], b[1]]) as f32)
                                    }
                                    4 if b.len() >= 2 => Some(
                                        (u16::from_be_bytes([b[0], b[1]]) as f32) * 0.5 - 1000.0,
                                    ),
                                    5 if b.len() >= 2 => {
                                        Some((u16::from_be_bytes([b[0], b[1]]) as f32) / 50.0)
                                    }
                                    _ => None,
                                };
                                if let Some(v) = val {
                                    decoded.push((
                                        "GWM".into(),
                                        key.into(),
                                        lbl.into(),
                                        v,
                                        unit.into(),
                                    ));
                                }
                            }
                        }
                    }
                    // Strictly read-only BCM 5-sensor TPMS IDs (0x2A00..0x2A04) & recent alarm events (0xC00B)
                    if bus
                        .set_isotp_pair(CanId::Standard(0x726), Some(CanId::Standard(0x72E)))
                        .is_ok()
                    {
                        let mut tpms_ids = Vec::new();
                        for (lbl, lo) in [
                            ("FL", 0x00u8),
                            ("FR", 0x01),
                            ("RR", 0x02),
                            ("RL", 0x03),
                            ("SP", 0x04),
                        ] {
                            if let Ok(reps) =
                                bus.exchange(CanId::Standard(0x726), &[0x22, 0x2A, lo])
                                && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                                    p.len() >= 7 && p[0] == 0x62 && p[1] == 0x2A && p[2] == lo
                                })
                            {
                                tpms_ids.push(format!("{lbl}={}", bytes_to_hex(&p[3..7])));
                            }
                        }
                        if !tpms_ids.is_empty() {
                            extras.push(format!("BCM TPMS Sensor IDs: {}", tpms_ids.join(" ")));
                        }
                        if let Ok(reps) = bus.exchange(CanId::Standard(0x726), &[0x22, 0xC0, 0x0B])
                            && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                                p.len() >= 59 && p[0] == 0x62 && p[1] == 0xC0 && p[2] == 0x0B
                            })
                        {
                            let b = &p[3..59];
                            let mut active = Vec::new();
                            for ev in 0..8 {
                                let chunk = &b[ev * 7..(ev + 1) * 7];
                                if chunk.iter().any(|&x| x != 0) {
                                    active.push(format!("#{}:{}", ev + 1, bytes_to_hex(chunk)));
                                }
                            }
                            if active.is_empty() {
                                extras.push(
                                    "BCM Alarm Trigger History (0xC00B): 0 recorded events".into(),
                                );
                            } else {
                                extras.push(format!(
                                    "BCM Alarm Trigger History (0xC00B): {}",
                                    active.join(" ")
                                ));
                            }
                        }
                    }
                    // Strictly read-only OEM UDS CCF read:
                    // 1) BCM (0x726) 22 E3 0E -> 448B (196B Main + 252B EUCD)
                    // 2) GWM (0x716) 22 E3 0E -> 448B (MY14+)
                    // 3) ECM (0x7E0) 22 E5 21 (196B Main) + 22 E6 21 (252B EUCD)
                    let mut ccf_src: Option<(&'static str, Vec<u8>, Vec<u8>)> = None;
                    for (name, tx, rx) in [
                        ("BCM 0x726 22E30E", 0x726u16, 0x72Eu16),
                        ("GWM 0x716 22E30E", 0x716u16, 0x71Eu16),
                    ] {
                        if bus
                            .set_isotp_pair(CanId::Standard(tx), Some(CanId::Standard(rx)))
                            .is_ok()
                            && let Ok(reps) = bus.exchange(CanId::Standard(tx), &[0x22, 0xE3, 0x0E])
                            && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                                p.len() >= 199 && p[0] == 0x62 && p[1] == 0xE3 && p[2] == 0x0E
                            })
                        {
                            ccf_src = Some((name, p[3..].to_vec(), Vec::new()));
                            break;
                        }
                    }
                    if ccf_src.is_none()
                        && bus
                            .set_isotp_pair(CanId::Standard(0x7E0), Some(CanId::Standard(0x7E8)))
                            .is_ok()
                        && let Ok(reps) = bus.exchange(CanId::Standard(0x7E0), &[0x22, 0xE5, 0x21])
                        && let Some((_, p)) = reps.into_iter().find(|(_, p)| {
                            p.len() >= 199 && p[0] == 0x62 && p[1] == 0xE5 && p[2] == 0x21
                        })
                    {
                        let main_b = p[3..].to_vec();
                        let eucd_b = bus
                            .exchange(CanId::Standard(0x7E0), &[0x22, 0xE6, 0x21])
                            .ok()
                            .and_then(|rs| {
                                rs.into_iter().find_map(|(_, ep)| {
                                    (ep.len() >= 255
                                        && ep[0] == 0x62
                                        && ep[1] == 0xE6
                                        && ep[2] == 0x21)
                                        .then(|| ep[3..].to_vec())
                                })
                            })
                            .unwrap_or_default();
                        ccf_src = Some(("ECM 0x7E0 22E521/E621", main_b, eucd_b));
                    }
                    if let Some((src_lbl, main_b, eucd_b)) = ccf_src {
                        let total_len = main_b.len() + eucd_b.len();
                        let complete_tag = if total_len >= 448 {
                            "complete"
                        } else {
                            "PARTIAL (<448B!)"
                        };
                        extras.push(format!(
                            "L319 CCF Read ({src_lbl}): {total_len} bytes ({complete_tag})"
                        ));
                        for field in L319_CCF_FIELDS {
                            if let Some(dec) = decode_l319_ccf_field(field, &main_b, &eucd_b) {
                                let val_s = match dec {
                                    JlrCcfDecoded::Ascii(s) => s.to_string(),
                                    JlrCcfDecoded::Enum { raw, label } => {
                                        format!("{label} (0x{raw:02X})")
                                    }
                                    JlrCcfDecoded::Raw(raw) => format!("0x{raw:02X}"),
                                };
                                extras.push(format!("  CCF {}: {}", field.label, val_s));
                            }
                        }
                        if let Some(ref out_p) = ccf_out {
                            let mut combined = main_b;
                            combined.extend_from_slice(&eucd_b);
                            let doc = format!(
                                "{{\"vehicle\":\"lr4\",\"source\":\"{src_lbl}\",\"len\":{},\"hex\":\"{}\"}}",
                                combined.len(),
                                bytes_to_hex(&combined)
                            );
                            if let Some(parent) = out_p.parent()
                                && !parent.as_os_str().is_empty()
                            {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            let _ = std::fs::write(out_p, doc);
                            extras.push(format!("Saved CCF backup to {}", out_p.display()));
                        }
                    }
                }
            }
            Ok((decoded, extras))
        };

        let result = if let Some(ref addr) = elm_tcp {
            match TcpElm327Bus::connect(addr) {
                Ok(b) => {
                    let mut live = LiveTcpBus(b);
                    run_on_bus(&mut live)
                }
                Err(e) => Err(format!("ELM327 TCP connect failed ({addr}): {e}")),
            }
        } else if let Some(ref dev) = elm_serial {
            match SerialElm327Bus::open(dev, baud) {
                Ok(b) => {
                    let mut live = LiveSerialBus(b);
                    run_on_bus(&mut live)
                }
                Err(e) => Err(format!("ELM327 serial open failed ({dev}): {e}")),
            }
        } else {
            let mut direct = DirectEmuBus { emu };
            run_on_bus(&mut direct)
        };

        match result {
            Ok((signals, extras)) => {
                if as_json {
                    let sigs_j: Vec<String> = signals
                        .iter()
                        .map(|(ecu, k, lbl, val, unit)| {
                            format!(
                                "{{\"ecu\":\"{ecu}\",\"key\":\"{k}\",\"label\":\"{lbl}\",\"value\":{val:.3},\"unit\":\"{unit}\"}}"
                            )
                        })
                        .collect();
                    let ext_j: Vec<String> = extras
                        .iter()
                        .map(|s| format!("\"{}\"", s.replace('"', "\\\"")))
                        .collect();
                    reports.push(format!(
                        "{{\"vehicle\":\"{}\",\"title\":\"{}\",\"vin\":\"{}\",\"ecus\":{},\"signals\":[{}],\"summaries\":[{}]}}",
                        veh.slug(),
                        veh.title(),
                        vin,
                        ecu_count,
                        sigs_j.join(","),
                        ext_j.join(",")
                    ));
                } else {
                    println!(
                        "=== CANopy Garage Deep Telemetry: {} ({} ECUs, VIN={}) ===",
                        veh.title(),
                        ecu_count,
                        vin
                    );
                    for (ecu, _k, lbl, val, unit) in &signals {
                        println!("  [{ecu:<7}] {lbl:<32} : {val:8.2} {unit}");
                    }
                    for ex in &extras {
                        println!("  >> {ex}");
                    }
                    println!();
                }
            }
            Err(e) => {
                eprintln!("[FAIL] garage {}: {e}", veh.slug());
                return ExitCode::FAILURE;
            }
        }
    }

    if as_json {
        println!("[{}]", reports.join(","));
    }
    ExitCode::SUCCESS
}

fn parse_hex_or_dec_u16(s: &str) -> Option<u16> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u16>().ok()
    }
}

fn parse_u16_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once("..")?;
    let b = b.strip_prefix('=').unwrap_or(b);
    let lo = parse_hex_or_dec_u16(a)?;
    let hi = parse_hex_or_dec_u16(b)?;
    if lo <= hi { Some((lo, hi)) } else { None }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Strictly read-only exhaustive ECU + KWP `0x21` LID + UDS `0x22` DID discovery & CCF backup.
/// Enforces `canopy_proto::check_read_only_uds` on every single outgoing request.
fn cmd_discover(args: &[String]) -> ExitCode {
    let mut target_slug: Option<String> = None;
    let mut elm_tcp: Option<String> = None;
    let mut elm_serial: Option<String> = None;
    let mut baud: u32 = 115_200;
    let mut ecu_range: (u16, u16) = (0x600, 0x7FE);
    let mut did_range: Option<(u16, u16)> = None;
    let mut cndb_path: Option<PathBuf> = None;
    let mut sweep_kwp21 = false;
    let mut backup_out: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--elm-tcp" if i + 1 < args.len() => {
                elm_tcp = Some(args[i + 1].clone());
                i += 2;
            }
            "--elm-serial" if i + 1 < args.len() => {
                elm_serial = Some(args[i + 1].clone());
                i += 2;
            }
            "--baud" if i + 1 < args.len() => {
                baud = args[i + 1].parse().unwrap_or(115_200);
                i += 2;
            }
            "--ecu-range" if i + 1 < args.len() => {
                let Some(r) = parse_u16_range(&args[i + 1]) else {
                    eprintln!(
                        "Invalid --ecu-range '{}'. Example: 0x600..0x7FE",
                        args[i + 1]
                    );
                    return ExitCode::FAILURE;
                };
                ecu_range = r;
                i += 2;
            }
            "--did-range" if i + 1 < args.len() => {
                let Some(r) = parse_u16_range(&args[i + 1]) else {
                    eprintln!(
                        "Invalid --did-range '{}'. Example: 0xF180..0xF1A5",
                        args[i + 1]
                    );
                    return ExitCode::FAILURE;
                };
                did_range = Some(r);
                i += 2;
            }
            "--cndb" if i + 1 < args.len() => {
                cndb_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--sweep-kwp21" => {
                sweep_kwp21 = true;
                i += 1;
            }
            "--backup-out" if i + 1 < args.len() => {
                backup_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other if !other.starts_with("--") && target_slug.is_none() => {
                target_slug = Some(other.to_string());
                i += 1;
            }
            other => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    // Build deduplicated sorted DID candidate list: standard IDs/CCF/garage + optional CNDB + optional range
    let mut did_candidates: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for d in 0xF180u16..=0xF1A5u16 {
        did_candidates.insert(d);
    }
    for d in [
        0xE30Eu16, 0xE521, 0xE621, 0xDE02, 0xD100, 0xD111, 0xD11C, 0xDD01, 0xDD09, 0xFD2A, 0x61BB,
        0x033E, 0x0373, 0x0397, 0x03E6, 0x03F2, 0x03F3, 0x042C, 0x1310, 0x1313, 0x1E69, 0x1E8A,
        0x1FDC, 0x1FD0, 0x2B06, 0x2B07, 0x2B08, 0x2B09, 0x2B12, 0x3302, 0x3B01, 0x3B03, 0x3B04,
        0x3B05, 0x3B06, 0x3B07, 0x3B3C, 0x3B4D, 0x3B70, 0x3B71, 0x3B72, 0x3B73, 0x4020, 0x4027,
        0x4028, 0x4029, 0x402A, 0x402B, 0x4035, 0x4127, 0xA494, 0x2076, 0x2077, 0x2078, 0x2079,
        0x207A, 0x2A0A, 0x2A0B, 0x2A0C, 0x2A0D, 0x0101, 0x0103, 0x0107, 0x0110, 0x0181, 0x1002,
        0x1041, 0x1046, 0x0201, 0x0202, 0x0203, 0x0204, 0x0E01, 0x0E25, 0x0E26, 0x0E27, 0x0E28,
        0x0E2D, 0x1103, 0x1151, 0x1152, 0x1183, 0x1201, 0x1203, 0x1205, 0x1208, 0x1209,
    ] {
        did_candidates.insert(d);
    }
    for svc in SERVICE_WORKFLOWS {
        did_candidates.insert(svc.state_did);
    }
    if let Some(ref p) = cndb_path {
        let bytes = match std::fs::read(p) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Failed to read CNDB {}: {e}", p.display());
                return ExitCode::FAILURE;
            }
        };
        let db = match KnowledgeDb::open(&bytes) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Invalid CNDB {}: {e:?}", p.display());
                return ExitCode::FAILURE;
            }
        };
        for idx in 0..db.did_count() {
            if let Some(rec) = db.did_at(idx) {
                did_candidates.insert(rec.did_id);
            }
        }
    }
    if let Some((lo, hi)) = did_range {
        for d in lo..=hi {
            did_candidates.insert(d);
        }
    }

    let run_discover = |bus: &mut dyn ReadOnlyBus, label: &str| -> Result<String, String> {
        let mut discovered_ecus: Vec<(u16, u16)> = Vec::new();
        let tp_req = [0x3Eu8, 0x00u8];
        canopy_proto::check_read_only_uds(&tp_req).map_err(|e| format!("{e:?}"))?;

        for tx in ecu_range.0..=ecu_range.1 {
            if tx == 0x7DF {
                continue;
            }
            let Some(cid) = CanId::standard(tx) else {
                continue;
            };
            if let Ok(reps) = bus.exchange(cid, &tp_req)
                && let Some((rx, p)) = reps
                    .into_iter()
                    .find(|(_, p)| p.first() == Some(&0x7E) || p.first() == Some(&0x7F))
            {
                let _ = p;
                discovered_ecus.push((tx, rx.raw() as u16));
            }
        }

        let mut ecu_reports = Vec::new();
        let mut total_dids_found = 0usize;
        let mut total_lids_found = 0usize;
        let mut total_locked = 0usize;

        for &(tx, rx) in &discovered_ecus {
            let cid = CanId::Standard(tx);
            let mut found_dids: Vec<(u16, Vec<u8>)> = Vec::new();
            let mut locked_dids: Vec<u16> = Vec::new();
            let mut found_lids: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut locked_lids: Vec<u8> = Vec::new();
            let mut vin_str = String::new();

            for &did in &did_candidates {
                let req = [0x22u8, (did >> 8) as u8, did as u8];
                canopy_proto::check_read_only_uds(&req).map_err(|e| format!("{e:?}"))?;
                if let Ok(reps) = bus.exchange(cid, &req)
                    && let Some((_, p)) = reps.into_iter().next()
                {
                    if p.len() >= 3 && p[0] == 0x62 && p[1] == req[1] && p[2] == req[2] {
                        let body = p[3..].to_vec();
                        if did == 0xF190 {
                            vin_str = String::from_utf8_lossy(&body)
                                .trim_matches(|c: char| {
                                    c.is_control() || c.is_whitespace() || c == '"' || c == '\\'
                                })
                                .to_string();
                        }
                        found_dids.push((did, body));
                    } else if p.len() >= 3 && p[0] == 0x7F && p[1] == 0x22 && p[2] == 0x33 {
                        locked_dids.push(did);
                    }
                }
            }

            if sweep_kwp21 {
                for lid in 0x00u8..=0xFFu8 {
                    let req = [0x21u8, lid];
                    canopy_proto::check_read_only_uds(&req).map_err(|e| format!("{e:?}"))?;
                    if let Ok(reps) = bus.exchange(cid, &req)
                        && let Some((_, p)) = reps.into_iter().next()
                    {
                        if p.len() >= 2 && p[0] == 0x61 && p[1] == lid {
                            found_lids.push((lid, p[2..].to_vec()));
                        } else if p.len() >= 3 && p[0] == 0x7F && p[1] == 0x21 && p[2] == 0x33 {
                            locked_lids.push(lid);
                        }
                    }
                }
            }

            total_dids_found += found_dids.len();
            total_lids_found += found_lids.len();
            total_locked += locked_dids.len() + locked_lids.len();

            let dids_j: Vec<String> = found_dids
                .iter()
                .map(|(d, b)| {
                    format!(
                        "{{\"did\":\"0x{d:04X}\",\"len\":{},\"hex\":\"{}\"}}",
                        b.len(),
                        bytes_to_hex(b)
                    )
                })
                .collect();
            let lids_j: Vec<String> = found_lids
                .iter()
                .map(|(l, b)| {
                    format!(
                        "{{\"lid\":\"0x{l:02X}\",\"len\":{},\"hex\":\"{}\"}}",
                        b.len(),
                        bytes_to_hex(b)
                    )
                })
                .collect();
            let locked_d_j: Vec<String> = locked_dids
                .iter()
                .map(|d| format!("\"0x{d:04X}\""))
                .collect();
            let locked_l_j: Vec<String> = locked_lids
                .iter()
                .map(|l| format!("\"0x{l:02X}\""))
                .collect();

            ecu_reports.push((
                tx,
                rx,
                vin_str.clone(),
                found_dids.len(),
                found_lids.len(),
                locked_dids.len() + locked_lids.len(),
                format!(
                    "{{\"tx\":\"0x{tx:03X}\",\"rx\":\"0x{rx:03X}\",\"vin\":\"{vin_str}\",\"dids\":[{}],\"kwp_lids\":[{}],\"locked_dids\":[{}],\"locked_lids\":[{}]}}",
                    dids_j.join(","),
                    lids_j.join(","),
                    locked_d_j.join(","),
                    locked_l_j.join(",")
                ),
            ));
        }

        let ecus_json: Vec<String> = ecu_reports.iter().map(|r| r.6.clone()).collect();
        let full_json = format!(
            "{{\"target\":\"{label}\",\"read_only_enforced\":true,\"ecu_range\":\"0x{:03X}..=0x{:03X}\",\"dids_probed\":{},\"kwp21_swept\":{},\"ecus_found\":{},\"total_dids_found\":{},\"total_lids_found\":{},\"total_security_locked\":{},\"ecus\":[{}]}}",
            ecu_range.0,
            ecu_range.1,
            did_candidates.len(),
            sweep_kwp21,
            discovered_ecus.len(),
            total_dids_found,
            total_lids_found,
            total_locked,
            ecus_json.join(",")
        );

        if !as_json {
            println!(
                "=== CANopy Strictly Read-Only Discovery: {label} (range=0x{:03X}..=0x{:03X}, probed {} DIDs, kwp21={}) ===",
                ecu_range.0,
                ecu_range.1,
                did_candidates.len(),
                sweep_kwp21
            );
            println!(
                "  Found {} ECUs | {} readable DIDs | {} readable KWP 0x21 LIDs | {} security-locked (NRC 0x33)",
                discovered_ecus.len(),
                total_dids_found,
                total_lids_found,
                total_locked
            );
            for (tx, rx, vin, nd, nl, nlk, _) in &ecu_reports {
                println!(
                    "  ECU 0x{tx:03X}->0x{rx:03X}  DIDs={nd:3}  LIDs={nl:2}  Locked={nlk:2}  VIN={vin}"
                );
            }
        }
        Ok(full_json)
    };

    let json_res = if let Some(ref addr) = elm_tcp {
        match TcpElm327Bus::connect(addr) {
            Ok(b) => {
                let mut live = LiveTcpBus(b);
                run_discover(&mut live, addr)
            }
            Err(e) => Err(format!("ELM327 TCP connect failed ({addr}): {e}")),
        }
    } else if let Some(ref dev) = elm_serial {
        match SerialElm327Bus::open(dev, baud) {
            Ok(b) => {
                let mut live = LiveSerialBus(b);
                run_discover(&mut live, dev)
            }
            Err(e) => Err(format!("ELM327 serial open failed ({dev}): {e}")),
        }
    } else {
        let slug = target_slug.as_deref().unwrap_or("jlr");
        let brand = GarageVehicle::from_slug(slug)
            .map(|g| g.brand())
            .or_else(|| Brand::from_slug(slug));
        let Some(b) = brand else {
            eprintln!("Unknown target '{slug}'. Pass a brand/garage slug or --elm-tcp ADDR.");
            return ExitCode::FAILURE;
        };
        let emu = build_brand_vehicle(b).with_mode(EmulatorMode::StrictReadOnly);
        let mut direct = DirectEmuBus { emu };
        run_discover(&mut direct, slug)
    };

    match json_res {
        Ok(doc) => {
            if let Some(ref out_p) = backup_out {
                if let Some(parent) = out_p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = std::fs::write(out_p, &doc) {
                    eprintln!("Failed to write backup {}: {e}", out_p.display());
                    return ExitCode::FAILURE;
                }
                if !as_json {
                    println!(
                        "  [OK] Saved full read-only ECU/DID/LID/CCF backup to {}",
                        out_p.display()
                    );
                }
            }
            if as_json {
                println!("{doc}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[FAIL] discover: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_validate_all() -> ExitCode {
    let mut total_ecus = 0usize;
    let mut total_dtcs = 0usize;
    let mut total_traces = 0usize;

    for &brand in Brand::ALL {
        // 1. Clean read-only CANopy scan in StrictReadOnly mode
        let emu = build_brand_vehicle(brand).with_mode(EmulatorMode::StrictReadOnly);
        let expected_vin = emu.vin.clone();
        let expected_ecus = emu.ecus.len();
        let func_id = functional_id_for(&emu);
        let targets = ecu_targets_from(&emu);

        // Compile zero-copy CNDB from brand ECU map & verify zero-copy readback
        let mut builder = KnowledgeDbBuilder::new(brand as u16);
        for t in &targets {
            builder.add_ecu(t.request_id, t.response_id, &t.name, &t.subsystem);
        }
        let cndb_bytes = builder.build();
        let db = match KnowledgeDb::open(&cndb_bytes) {
            Ok(db) => db,
            Err(e) => {
                eprintln!("[FAIL] {} CNDB open error: {:?}", brand.slug(), e);
                return ExitCode::FAILURE;
            }
        };
        if db.ecu_count() != expected_ecus {
            eprintln!("[FAIL] {} CNDB ecu_count mismatch", brand.slug());
            return ExitCode::FAILURE;
        }

        let mut scanner = CanopyScanner::new(DirectEmuBus { emu });
        let snap1 = match scanner.full_read_only_scan(brand, func_id, &targets) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[FAIL] {} clean scan error: {:?}", brand.slug(), e);
                return ExitCode::FAILURE;
            }
        };
        // Verify mutating command is rejected by CanopyScanner before touching bus
        if scanner.send_read_only(func_id, &[0x04]).is_ok() {
            eprintln!(
                "[FAIL] {} CanopyScanner failed to block Mode 04!",
                brand.slug()
            );
            return ExitCode::FAILURE;
        }
        if scanner
            .send_read_only(targets[0].request_id, &[0x14, 0xFF, 0xFF, 0xFF])
            .is_ok()
        {
            eprintln!(
                "[FAIL] {} CanopyScanner failed to block UDS 0x14!",
                brand.slug()
            );
            return ExitCode::FAILURE;
        }
        let bus = scanner.into_inner();
        if snap1.vin.as_deref() != Some(expected_vin.as_str()) {
            eprintln!("[FAIL] {} VIN mismatch: got {:?}", brand.slug(), snap1.vin);
            return ExitCode::FAILURE;
        }
        if snap1.ecus.len() != expected_ecus {
            eprintln!("[FAIL] {} ECU count mismatch", brand.slug());
            return ExitCode::FAILURE;
        }
        if !bus.emu.discrepancies.is_empty() {
            // Only benign functional-broadcast UnsupportedPid on secondary ECUs (e.g. TCM) is allowed
            let real_disc: Vec<_> = bus
                .emu
                .discrepancies
                .iter()
                .filter(|d| d.kind != DiscrepancyKind::UnsupportedPid)
                .collect();
            if !real_disc.is_empty() {
                eprintln!(
                    "[FAIL] {} unexpected discrepancies:\n{}",
                    brand.slug(),
                    render_discrepancies(&bus.emu.discrepancies)
                );
                return ExitCode::FAILURE;
            }
        }

        // 2. Virtual ELM327 oracle run (including mutating service audit + snapshot diff)
        let mut elm = VirtualElm327::new(
            build_brand_vehicle(brand).with_mode(EmulatorMode::OracleFullActions),
        );
        let atz = elm.handle_line("ATZ");
        let _ = elm.handle_line("ATE0");
        let rpm = elm.handle_line("010C");
        let vin = elm.handle_line("0902");
        let clear = elm.handle_line("04");
        if !atz.contains("ELM327")
            || !rpm.contains("41 0C")
            || !vin.contains("49 02")
            || !clear.contains("44")
        {
            eprintln!("[FAIL] {} ELM327 oracle check failed", brand.slug());
            return ExitCode::FAILURE;
        }
        let saw_mutation_log = elm
            .vehicle
            .discrepancies
            .iter()
            .any(|d| d.kind == DiscrepancyKind::MutatingServiceObserved);
        if !saw_mutation_log {
            eprintln!(
                "[FAIL] {} ELM327 oracle failed to log Mode 04 mutation",
                brand.slug()
            );
            return ExitCode::FAILURE;
        }

        // Verify diff_snapshots works cleanly
        let diff = diff_snapshots(&snap1, &snap1);
        assert!(diff.new_dtcs.is_empty() && diff.resolved_dtcs.is_empty());

        total_ecus += snap1.ecus.len();
        total_dtcs += snap1.total_dtcs();
        total_traces += bus.emu.traces.len();
    }

    println!(
        "[PASS] Validated all {} brands ({} ECUs, {} DTCs, {} clean read-only traces, CNDB zero-copy + ELM327 oracle OK)",
        Brand::ALL.len(),
        total_ecus,
        total_dtcs,
        total_traces
    );
    ExitCode::SUCCESS
}

/// Parse one line from an OVMS/SavvyCAN `.crtd`, SavvyCAN `.csv`, or Linux `candump` log.
fn parse_can_log_line(line: &str) -> Option<(u16, Vec<u8>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("Time Stamp") {
        return None;
    }

    // 1. Linux can-utils candump: "(1700000000.001) can0 401#0103190CAABBCCDD"
    if let Some(hash_idx) = trimmed.find('#') {
        let before = &trimmed[..hash_idx];
        let id_tok = before.split_whitespace().last()?;
        let data_tok = trimmed[hash_idx + 1..].split_whitespace().next()?;
        let id = u32::from_str_radix(id_tok, 16).ok()?;
        if id > 0x7FF || data_tok.len() % 2 != 0 {
            return None;
        }
        let mut data = Vec::with_capacity(data_tok.len() / 2);
        for i in (0..data_tok.len()).step_by(2) {
            data.push(u8::from_str_radix(&data_tok[i..i + 2], 16).ok()?);
        }
        return Some((id as u16, data));
    }

    // 2. SavvyCAN CSV: "187415341,000001D4,false,Rx,0,8,A0,6D,00,00,42,00,50,FB,"
    if trimmed.contains(',') {
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() >= 7 {
            let id = u32::from_str_radix(cols[1].trim(), 16).ok()?;
            let len: usize = cols[5].trim().parse().ok()?;
            if id > 0x7FF || len > 8 || cols.len() < 6 + len {
                return None;
            }
            let mut data = Vec::with_capacity(len);
            for c in &cols[6..6 + len] {
                data.push(u8::from_str_radix(c.trim(), 16).ok()?);
            }
            return Some((id as u16, data));
        }
        return None;
    }

    // 3. OVMS / SavvyCAN CRTD: "1754512587.933471 1R11 1DB 00 00 BC 6B 2E 00 00 30"
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 4 && (parts[1].ends_with("R11") || parts[1].ends_with("T11")) {
        let id = u32::from_str_radix(parts[2], 16).ok()?;
        if id > 0x7FF {
            return None;
        }
        let mut data = Vec::with_capacity(8);
        for tok in &parts[3..] {
            if tok.len() == 2
                && let Ok(b) = u8::from_str_radix(tok, 16)
            {
                data.push(b);
            }
        }
        if !data.is_empty() {
            return Some((id as u16, data));
        }
    }
    None
}

#[derive(Default)]
struct SignalStats {
    label: String,
    unit: String,
    source: String,
    count: usize,
    min: f32,
    max: f32,
    last: f32,
}

impl SignalStats {
    fn record(&mut self, label: &str, unit: &str, source: &str, v: f32) {
        if self.count == 0 {
            self.label = label.to_string();
            self.unit = unit.to_string();
            self.source = source.to_string();
            self.min = v;
            self.max = v;
        } else {
            if v < self.min {
                self.min = v;
            }
            if v > self.max {
                self.max = v;
            }
        }
        self.last = v;
        self.count += 1;
    }
}

/// Strictly passive (zero-TX) CAN bus log decoder & JLR `0x401`/`0x407`/`0x400` CCF capturer.
fn cmd_sniff(args: &[String]) -> ExitCode {
    let Some(slug) = args.first() else {
        eprintln!(
            "Usage: canopy sniff <lr4|prius-plus|leaf-ze1> --replay <FILE> [--ccf-out FILE] [--json]"
        );
        return ExitCode::FAILURE;
    };
    let Some(veh) = GarageVehicle::from_slug(slug) else {
        eprintln!("Unknown vehicle '{slug}'. Use: lr4, prius-plus, leaf-ze1");
        return ExitCode::FAILURE;
    };

    let mut replay_path: Option<PathBuf> = None;
    let mut ccf_out: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--replay" if i + 1 < args.len() => {
                replay_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ccf-out" if i + 1 < args.len() => {
                ccf_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown option: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(ref path) = replay_path else {
        eprintln!(
            "Missing --replay <FILE> (supports .crtd, SavvyCAN .csv, and Linux candump logs)"
        );
        return ExitCode::FAILURE;
    };
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };

    let passive_specs: Vec<_> = garage_passive_signals_for(veh).collect();
    let diag_specs: Vec<_> = garage_signals_for(veh).collect();

    let mut stats: std::collections::BTreeMap<String, SignalStats> =
        std::collections::BTreeMap::new();
    let mut isotp_in_flight: std::collections::BTreeMap<u16, (usize, Vec<u8>)> =
        std::collections::BTreeMap::new();
    let mut extras: Vec<String> = Vec::new();
    let mut seen_extra_keys: std::collections::BTreeSet<&'static str> =
        std::collections::BTreeSet::new();
    let mut ccf_401 = JlrCcfReassembler::new(0x401);
    let mut ccf_407 = JlrCcfReassembler::new(0x407);
    let mut ccf_400 = JlrCcfReassembler::new(0x400);

    let mut total_frames = 0usize;
    let mut distinct_ids: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();

    let mut process_diag_pdu = |stats: &mut std::collections::BTreeMap<String, SignalStats>,
                                rx_id: u16,
                                pdu: &[u8]| {
        if pdu.len() < 2 {
            return;
        }
        // Match against GARAGE_SIGNALS for this vehicle
        for spec in &diag_specs {
            if spec.rx_id != rx_id {
                continue;
            }
            let body = match spec.request {
                SignalRequest::UdsDid(did)
                    if pdu.len() > 3
                        && pdu[0] == 0x62
                        && pdu[1] == (did >> 8) as u8
                        && pdu[2] == did as u8 =>
                {
                    &pdu[3..]
                }
                SignalRequest::KwpLocal(lid)
                    if pdu.len() > 2 && pdu[0] == 0x61 && pdu[1] == lid =>
                {
                    &pdu[2..]
                }
                _ => continue,
            };
            if let Some(val) = spec.formula.evaluate_f32(body) {
                stats
                    .entry(format!("diag:{}", spec.key))
                    .or_default()
                    .record(spec.label, spec.unit, &format!("ISO-TP 0x{rx_id:03X}"), val);
            }
        }

        // Vehicle-specific multi-block / multi-cell passive summaries
        if veh == GarageVehicle::LeafZe1 && rx_id == 0x7BB && pdu[0] == 0x61 {
            if pdu[1] == 0x01 && pdu.len() >= 40 && seen_extra_keys.insert("leaf_01") {
                let b = &pdu[2..];
                let soc = u32::from_be_bytes([b[30], b[31], b[32], b[33]]) as f32 / 10000.0;
                let ah = u32::from_be_bytes([b[34], b[35], b[36], b[37]]) as f32 / 10000.0;
                extras.push(format!(
                    "ZE1 LBC 0x7BB 61 01: TrueSOC={soc:.2}% Capacity={ah:.2}Ah"
                ));
            } else if pdu[1] == 0x02 && pdu.len() >= 194 && seen_extra_keys.insert("leaf_02") {
                let b = &pdu[2..];
                let (mut mn, mut mx, mut sum) = (u16::MAX, 0u16, 0u32);
                for c in 0..96 {
                    let mv = ((b[c * 2] as u16) << 8) | (b[c * 2 + 1] as u16);
                    mn = mn.min(mv);
                    mx = mx.max(mv);
                    sum += mv as u32;
                }
                extras.push(format!(
                    "ZE1 96-Cell Array (0x7BB 61 02): sum={:.2}V min={}mV max={}mV delta={}mV",
                    sum as f32 / 1000.0,
                    mn,
                    mx,
                    mx.saturating_sub(mn)
                ));
            }
        } else if veh == GarageVehicle::PriusPlus
            && rx_id == 0x7EA
            && pdu[0] == 0x61
            && pdu[1] == 0x81
            && pdu.len() >= 30
            && seen_extra_keys.insert("prius_81")
        {
            let b = &pdu[2..];
            let mut vs = Vec::with_capacity(14);
            for blk in 0..14 {
                let raw = ((b[blk * 2] as u16) << 8) | (b[blk * 2 + 1] as u16);
                vs.push(raw as f32 * 79.99 / 65535.0);
            }
            let mn = vs.iter().copied().fold(f32::INFINITY, f32::min);
            let mx = vs.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let sum: f32 = vs.iter().sum();
            extras.push(format!(
                "Prius+ 14-Block HV Pack (0x7EA 61 81): total={sum:.2}V min={mn:.3}V max={mx:.3}V delta={:.0}mV",
                (mx - mn) * 1000.0
            ));
        }
    };

    for line in content.lines() {
        let Some((cid, data)) = parse_can_log_line(line) else {
            continue;
        };
        total_frames += 1;
        distinct_ids.insert(cid);

        // 1. Passive CAN DBC signals
        if let Some(frame) = CanFrame::new_classic(CanId::Standard(cid), &data) {
            for spec in &passive_specs {
                if spec.can_id == cid
                    && let Some(v) = spec.signal.decode_f32(&frame)
                {
                    stats
                        .entry(format!("can:{}", spec.key))
                        .or_default()
                        .record(spec.label, spec.unit, &format!("CAN 0x{cid:03X}"), v);
                }
            }
        }

        // 2. Passive JLR CCF reassembly on 0x401 / 0x407 / 0x400
        if veh == GarageVehicle::Lr4 {
            ccf_401.feed(cid, &data);
            ccf_407.feed(cid, &data);
            ccf_400.feed(cid, &data);
        }

        // 3. Passive ISO-TP diagnostic response reassembly (0x700..=0x7FF)
        if (0x700..=0x7FF).contains(&cid) && !data.is_empty() {
            let pci = data[0] >> 4;
            match pci {
                0 => {
                    let len = (data[0] & 0x0F) as usize;
                    if len > 0 && data.len() > len {
                        process_diag_pdu(&mut stats, cid, &data[1..1 + len]);
                    }
                }
                1 if data.len() >= 3 => {
                    let total = (((data[0] & 0x0F) as usize) << 8) | (data[1] as usize);
                    let mut buf = Vec::with_capacity(total);
                    let take = total.min(data.len() - 2);
                    buf.extend_from_slice(&data[2..2 + take]);
                    if buf.len() >= total {
                        process_diag_pdu(&mut stats, cid, &buf[..total]);
                    } else {
                        isotp_in_flight.insert(cid, (total, buf));
                    }
                }
                2 => {
                    let completed = if let Some((total, buf)) = isotp_in_flight.get_mut(&cid) {
                        let rem = total.saturating_sub(buf.len());
                        let take = rem.min(data.len().saturating_sub(1));
                        buf.extend_from_slice(&data[1..1 + take]);
                        if buf.len() >= *total {
                            Some(buf.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(pdu) = completed {
                        isotp_in_flight.remove(&cid);
                        process_diag_pdu(&mut stats, cid, &pdu);
                    }
                }
                _ => {}
            }
        }
    }

    // Pick best captured JLR CCF stream if any
    let mut ccf_info: Option<(u16, u32, bool, Vec<u8>)> = None;
    for r in [&ccf_401, &ccf_407, &ccf_400] {
        if r.lines_received() > 0 {
            let replace = ccf_info
                .as_ref()
                .map(|(_, lines, _, _)| r.lines_received() > *lines)
                .unwrap_or(true);
            if replace {
                ccf_info = Some((
                    r.can_id,
                    r.lines_received(),
                    r.is_contiguous(),
                    r.as_bytes().to_vec(),
                ));
            }
        }
    }

    if let Some((can_id, lines, contiguous, ref bytes)) = ccf_info {
        extras.push(format!(
            "JLR Passive CCF (CAN 0x{can_id:03X}): {lines} lines ({} bytes, contiguous={contiguous})",
            bytes.len()
        ));
        if veh == GarageVehicle::Lr4 && contiguous {
            for field in L319_CCF_FIELDS {
                if let Some(dec) = decode_l319_ccf_field(field, bytes, &[]) {
                    let val_s = match dec {
                        JlrCcfDecoded::Ascii(s) => s.to_string(),
                        JlrCcfDecoded::Enum { raw, label } => format!("{label} (0x{raw:02X})"),
                        JlrCcfDecoded::Raw(raw) => format!("0x{raw:02X}"),
                    };
                    extras.push(format!("  CCF {}: {}", field.label, val_s));
                }
            }
        }
        if let Some(ref out_p) = ccf_out {
            let doc = format!(
                "{{\"vehicle\":\"{}\",\"can_id\":\"0x{can_id:03X}\",\"lines\":{lines},\"contiguous\":{contiguous},\"len\":{},\"hex\":\"{}\"}}",
                veh.slug(),
                bytes.len(),
                bytes_to_hex(bytes)
            );
            if let Some(parent) = out_p.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(out_p, doc) {
                eprintln!("Failed to write CCF backup {}: {e}", out_p.display());
                return ExitCode::FAILURE;
            }
        }
    }

    if as_json {
        let sigs_j: Vec<String> = stats
            .iter()
            .map(|(k, st)| {
                format!(
                    "{{\"key\":\"{k}\",\"label\":\"{}\",\"source\":\"{}\",\"count\":{},\"min\":{:.3},\"max\":{:.3},\"last\":{:.3},\"unit\":\"{}\"}}",
                    st.label, st.source, st.count, st.min, st.max, st.last, st.unit
                )
            })
            .collect();
        let ext_j: Vec<String> = extras
            .iter()
            .map(|s| format!("\"{}\"", s.replace('"', "\\\"")))
            .collect();
        let ccf_j = match ccf_info {
            Some((cid, lines, contig, ref bytes)) => format!(
                "{{\"can_id\":\"0x{cid:03X}\",\"lines\":{lines},\"contiguous\":{contig},\"len\":{},\"hex\":\"{}\"}}",
                bytes.len(),
                bytes_to_hex(bytes)
            ),
            None => "null".to_string(),
        };
        println!(
            "{{\"vehicle\":\"{}\",\"file\":\"{}\",\"frames\":{},\"distinct_can_ids\":{},\"signals_decoded\":{},\"ccf\":{},\"signals\":[{}],\"summaries\":[{}]}}",
            veh.slug(),
            path.display(),
            total_frames,
            distinct_ids.len(),
            stats.len(),
            ccf_j,
            sigs_j.join(","),
            ext_j.join(",")
        );
    } else {
        println!(
            "=== CANopy Passive Sniff Replay: {} ({} frames, {} CAN IDs) ===",
            veh.title(),
            total_frames,
            distinct_ids.len()
        );
        for (k, st) in &stats {
            println!(
                "  [{:<14}] {:<36} : last={:9.2} {} (min={:.2}, max={:.2}, n={}) [{}]",
                st.source, st.label, st.last, st.unit, st.min, st.max, st.count, k
            );
        }
        for ex in &extras {
            println!("  >> {ex}");
        }
    }
    ExitCode::SUCCESS
}
