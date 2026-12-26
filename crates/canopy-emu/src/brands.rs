//! Multi-brand realistic virtual vehicle profiles for all 28 supported brands.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use canopy_proto::{Brand, CanId, LinkConfig, UdsDtc};

use crate::{
    ecu::{EcuConfig, make_dtc},
    vehicle::VehicleEmulator,
};

fn default_engine_pids(
    rpm: u16,
    coolant_c: i16,
    speed_kmh: u8,
    battery_mv: u16,
) -> BTreeMap<u8, Vec<u8>> {
    let mut m = BTreeMap::new();
    let rpm_raw = rpm.saturating_mul(4).to_be_bytes();
    let batt_raw = battery_mv.to_be_bytes();
    m.insert(0x04, vec![58]); // ~22.7% engine load
    m.insert(0x05, vec![(coolant_c + 40).clamp(0, 255) as u8]);
    m.insert(0x06, vec![130]); // +1.56% STFT B1
    m.insert(0x07, vec![126]); // -1.56% LTFT B1
    m.insert(0x0B, vec![34]); // 34 kPa MAP
    m.insert(0x0C, rpm_raw.to_vec());
    m.insert(0x0D, vec![speed_kmh]);
    m.insert(0x0E, vec![148]); // +10 deg timing advance
    m.insert(0x0F, vec![62]); // 22 C intake air temp
    m.insert(0x10, vec![0x01, 0xA4]); // 4.20 g/s MAF
    m.insert(0x11, vec![38]); // ~14.9% throttle
    m.insert(0x1F, vec![0x01, 0x2C]); // 300s runtime
    m.insert(0x21, vec![0x00, 0x00]); // 0 km MIL distance
    m.insert(0x2F, vec![168]); // ~65.9% fuel level
    m.insert(0x33, vec![101]); // 101 kPa baro
    m.insert(0x42, batt_raw.to_vec());
    m.insert(0x46, vec![58]); // 18 C ambient
    m.insert(0x5C, vec![132]); // 92 C oil temp
    m
}

#[allow(clippy::too_many_arguments)]
fn std_ecu(
    short: &str,
    long: &str,
    subsystem: &str,
    link: LinkConfig,
    req: u16,
    resp: u16,
    vin: &str,
    dtcs: Vec<UdsDtc>,
) -> EcuConfig {
    let mut cfg = EcuConfig::new(
        short,
        long,
        subsystem,
        link,
        CanId::Standard(req),
        CanId::Standard(resp),
    );
    cfg.vin = Some(alloc::string::ToString::to_string(vin));
    cfg.dtcs = dtcs;
    cfg
}

#[allow(clippy::too_many_arguments)]
fn ext_ecu(
    short: &str,
    long: &str,
    subsystem: &str,
    link: LinkConfig,
    req: u32,
    resp: u32,
    vin: &str,
    dtcs: Vec<UdsDtc>,
) -> EcuConfig {
    let mut cfg = EcuConfig::new(
        short,
        long,
        subsystem,
        link,
        CanId::Extended(req),
        CanId::Extended(resp),
    );
    cfg.vin = Some(alloc::string::ToString::to_string(vin));
    cfg.dtcs = dtcs;
    cfg
}

/// Construct a deterministic multi-ECU virtual vehicle for any of the 28 supported brands.
pub fn build_brand_vehicle(brand: Brand) -> VehicleEmulator {
    match brand {
        Brand::Jlr => build_jlr_lr4(),
        Brand::Toyota => build_toyota_prius_plus(),
        Brand::Nissan => build_nissan(),
        Brand::Honda => build_honda_ext29(),
        Brand::Vag => build_vag(),
        Brand::Bmw => build_bmw(),
        Brand::MercedesBenz => {
            build_mercedes(Brand::MercedesBenz, "W212 E350", "WDDHF5KB0EA000001")
        }
        Brand::Sprinter => build_mercedes(
            Brand::Sprinter,
            "Sprinter W906 316 CDI",
            "WDB9066351S000001",
        ),
        Brand::Ford => build_ford(),
        Brand::Volvo => build_volvo(),
        Brand::Gm => build_gm(),
        Brand::Hyundai => build_hyundai(),
        Brand::Mazda => build_standard_multi_ecu(
            brand,
            "Mazda CX-5 SkyActiv",
            2018,
            "JM3KFBCM0J0000001",
            700,
            89,
            14150,
        ),
        Brand::Mitsubishi => build_standard_multi_ecu(
            brand,
            "Mitsubishi Outlander",
            2017,
            "JA4AZ3A34HZ000001",
            740,
            87,
            14050,
        ),
        Brand::Opel => build_opel(),
        Brand::Porsche => build_porsche(),
        Brand::Psa => build_psa(),
        Brand::Renault => build_renault(),
        Brand::Subaru => build_subaru(),
        Brand::Suzuki => build_standard_multi_ecu(
            brand,
            "Suzuki Vitara 1.4T",
            2019,
            "TSMLYDA1S00000001",
            730,
            88,
            14100,
        ),
        Brand::Fiat => build_fiat(),
        Brand::Chrysler => build_chrysler(),
        Brand::Daewoo => build_standard_multi_ecu(
            brand,
            "Daewoo Lacetti",
            2008,
            "KL1NF196J8K000001",
            800,
            89,
            13900,
        ),
        Brand::Holden => build_standard_multi_ecu(
            brand,
            "Holden Commodore VF",
            2015,
            "6G1FB5E36FL000001",
            670,
            92,
            14150,
        ),
        Brand::Isuzu => build_standard_multi_ecu(
            brand,
            "Isuzu D-Max 3.0D",
            2018,
            "MPATFS85JHT000001",
            710,
            86,
            14000,
        ),
        Brand::Saab => build_standard_multi_ecu(
            brand,
            "Saab 9-3 2.0T",
            2010,
            "YS3FB49Y0A1000001",
            770,
            91,
            14000,
        ),
        Brand::Smart => build_standard_multi_ecu(
            brand,
            "Smart Fortwo 453",
            2017,
            "WME4533441K000001",
            820,
            88,
            14150,
        ),
        Brand::GenericObd => build_standard_multi_ecu(
            brand,
            "Generic SAE J1979 Reference Vehicle",
            2020,
            "1CAN0PY0000000001",
            750,
            90,
            14200,
        ),
    }
}

/// 2012 Land Rover Discovery 4 / LR4 (5.0 V8 508PN) — 32-ECU HS-CAN + MS-CAN topology.
fn build_jlr_lr4() -> VehicleEmulator {
    let vin = "SALAK2D42CA000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let ms = LinkConfig::MS_CAN_125K;

    // Build authentic 448-byte L319 Discovery 4 CCF (196B Main + 252B EUCD)
    let mut ccf = vec![0u8; 448];
    ccf[2] = 0x19; // MY2012 (half-year encoding: 0x15=2010, 0x17=2011, 0x19=2012)
    ccf[3..20].copy_from_slice(vin.as_bytes());
    ccf[20] = 0x02; // Automatic Transmission
    ccf[26] = 0x60 | 0x01; // AJ133 5.0L V8 Petrol + Naturally Aspirated
    ccf[33] = 0x10; // Rear Locking E-Diff fitted
    ccf[34] = 0x04 | 0x08; // 4-Corner Air Suspension + Terrain Response
    ccf[36] = 0x01; // TPMS fitted
    ccf[37] = 0x01; // LHD
    ccf[76] = 0x01; // DAB fitted
    ccf[176] = 0x40; // 8-Speed ZF 8HP70
    ccf[184] = 0x40; // Standard Cruise Control
    // EUCD block (offset +196)
    ccf[196 + 13] = 0x03; // Bi-Xenon Auto Level
    ccf[196 + 20] = 0x02; // Keyless Entry & Start
    ccf[196 + 21] = 0x02; // Fuel-Fired Heater (FFH Booster)
    ccf[196 + 36] = 0x01; // No BSM
    ccf[196 + 58] = 0x03; // Front & Rear Park Aid
    ccf[196 + 63] = 0x02; // Rear A/C
    ccf[196 + 85] = 0x02; // Memory Seats
    ccf[196 + 98] = 0x02; // Surround Cameras (IPMB)
    ccf[196 + 118] = 0x04; // Premium Audio (Harman/Kardon)
    ccf[196 + 126] = 0x02; // Navigation Europe
    ccf[196 + 156] = 0x04; // Bluetooth Handsfree + Audio Streaming
    ccf[196 + 206] = 0x02; // Front Parking Camera
    ccf[196 + 219] = 0x04; // Left & Right Side Cameras

    let mut ecm = std_ecu(
        "ECM",
        "Engine Control Module (3.0 SDV6 / 5.0 V8)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0137", 0x00, 0x04)], // Pending O2 Bank 1 Sensor 2
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(640, 92, 0, 14250);
    ecm.mode01_pids.insert(0x23, 350u16.to_be_bytes().to_vec()); // Fuel rail gauge pressure: 3500 kPa (raw * 10)
    ecm.mode01_pids.insert(0x2F, vec![178]); // Fuel tank level: ~69.8% (178 * 100 / 255)
    ecm.uds_dids.insert(0xD100, vec![0x02, 0x80]);
    // Authentic L319 OEM ECM live telemetry DIDs (petrol AJ133/AJ126 + diesel SDV6)
    ecm.uds_dids.insert(0xF423, 350u16.to_be_bytes().to_vec()); // Fuel rail pressure: 3,500 kPa (raw * 10, matches Mode 01 PID 0x23)
    ecm.uds_dids.insert(0x03DC, 350u16.to_be_bytes().to_vec()); // Desired fuel rail pressure: 3,500 kPa
    ecm.uds_dids.insert(0xF405, vec![130]); // Coolant temp: 90 C (130 - 40)
    ecm.uds_dids.insert(0xF406, vec![129]); // STFT B1: +0.78%
    ecm.uds_dids.insert(0xF407, vec![130]); // LTFT B1: +1.56%
    ecm.uds_dids.insert(0xF408, vec![128]); // STFT B2: 0.00%
    ecm.uds_dids.insert(0xF409, vec![131]); // LTFT B2: +2.34%
    ecm.uds_dids.insert(0xF43C, 4650u16.to_be_bytes().to_vec()); // Cat temp B1S1: 425.0 C
    ecm.uds_dids.insert(0xF43D, 4520u16.to_be_bytes().to_vec()); // Cat temp B1S2: 412.0 C
    ecm.uds_dids.insert(0x040E, 1200u32.to_be_bytes().to_vec()); // Cam adapt intake B1: 1.20 deg
    ecm.uds_dids.insert(0x040F, 950u32.to_be_bytes().to_vec()); // Cam adapt exhaust B1: 0.95 deg
    ecm.uds_dids.insert(0x0410, 1350u32.to_be_bytes().to_vec()); // Cam adapt intake B2: 1.35 deg
    ecm.uds_dids.insert(0x0411, 1050u32.to_be_bytes().to_vec()); // Cam adapt exhaust B2: 1.05 deg
    ecm.uds_dids.insert(0x0330, 500u32.to_be_bytes().to_vec()); // Live VVT intake B1: 0.50 deg
    ecm.uds_dids.insert(0x032F, 400u32.to_be_bytes().to_vec()); // Live VVT exhaust B1: 0.40 deg
    ecm.uds_dids.insert(0x0337, 550u32.to_be_bytes().to_vec()); // Live VVT intake B2: 0.55 deg
    ecm.uds_dids.insert(0x0331, 450u32.to_be_bytes().to_vec()); // Live VVT exhaust B2: 0.45 deg
    ecm.uds_dids.insert(0x03C3, vec![64]); // Fuel pressure relief valve duty: ~25.1%
    ecm.uds_dids.insert(0x053B, vec![0u8; 39]); // Per-cylinder misfire block: 0 misfires across all cylinders
    ecm.uds_dids.insert(0xDD01, vec![0x01, 0xF7, 0xB9]); // ECM odometer: 128,953 km (u24 BE)
    ecm.uds_dids.insert(0x033E, 13200u16.to_be_bytes().to_vec()); // Boost abs pressure: ~100.7 kPa (raw * 125 / 16384)
    ecm.uds_dids.insert(0x03E6, vec![68]); // Measured electronic oil level: 68 mm (OK)
    ecm.uds_dids.insert(0x03F2, vec![78]); // Engine oil volume: 7.8 L (raw / 10)
    ecm.uds_dids.insert(0x03F3, vec![130]); // Sump oil temp: 90 C (130 - 40)
    ecm.uds_dids.insert(0x1310, 13000u16.to_be_bytes().to_vec()); // Estimated oil temp: 90.0 C (13000 / 100 - 40)
    ecm.uds_dids.insert(0x1313, vec![130]); // Engine oil temp MY12+: 90 C (130 - 40)
    ecm.uds_dids.insert(0x0373, vec![0x01, 0x90, 0x01, 0x86]); // DPF diff pressure B1=3.20 kPa, B2=3.12 kPa (raw * 0.008)
    ecm.uds_dids.insert(0x042C, 18350u16.to_be_bytes().to_vec()); // DPF soot concentration: ~28.0%
    ecm.uds_dids.insert(0x0397, vec![68, 66]); // Exhaust gas temp pre-DPF: S1=272 C, S2=264 C (raw * 4)
    ecm.uds_dids.insert(0xE521, ccf[..196].to_vec()); // Main CCF backup block (196 bytes)
    ecm.uds_dids.insert(0xE621, ccf[196..].to_vec()); // EUCD CCF backup block (252 bytes)

    let mut tcm = std_ecu(
        "TCM",
        "Transmission Control Module (ZF 6HP28 / 8HP70)",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (640u16 * 4).to_be_bytes().to_vec());
    tcm.mode01_pids.insert(0x0D, vec![0]);
    tcm.uds_dids.insert(0x1E12, vec![0x00]); // Gear commanded: Park
    tcm.uds_dids.insert(0x1E1F, vec![0x00]); // Gear engaged: Park
    tcm.uds_dids.insert(0x1E69, vec![110]); // Gearbox oil temp (6HP): 70 C (110 - 40)
    tcm.uds_dids.insert(0x1FDC, vec![110]); // Gearbox oil temp (8HP): 70 C (110 - 40)
    tcm.uds_dids.insert(0x1FD0, vec![0x00]); // Current gear: 0 (Park/Neutral)
    tcm.uds_dids.insert(0x1FE0, vec![37]); // Current engine torque: 48 Nm ((37 - 25) * 4)
    tcm.uds_dids.insert(0x1F12, vec![55]); // Torque converter temp: 70 C (55 * 2 - 40)
    // ZF 6HP28 / 8HP70 clutch health & overheat forensics
    tcm.uds_dids.insert(0x1E65, vec![0]); // Trans fluid over-temp counter: 0
    tcm.uds_dids.insert(0x1E66, vec![0]); // Engine oil over-temp counter: 0
    tcm.uds_dids.insert(0x1E71, vec![0]); // Engine coolant over-temp counter: 0
    tcm.uds_dids.insert(0x1E6A, vec![0]); // TCM internal over-temp counter: 0
    // Clutch A..E signed i16 BE filling pressures (mbar: +30, -45, +10, +24, +36) & fill times (0.1ms: +12, -5, +8, +11, +16)
    tcm.uds_dids.insert(
        0x1E85,
        [30i16, -45, 10, 24, 36]
            .into_iter()
            .flat_map(i16::to_be_bytes)
            .collect(),
    );
    tcm.uds_dids.insert(
        0x1E7E,
        [120i16, -50, 80, 110, 160]
            .into_iter()
            .flat_map(i16::to_be_bytes)
            .collect(),
    );

    // Air Suspension / RLM: MY10+ Discovery 4 L319 uses 0x7D3 -> 0x7DB (OEM SDD verified)
    let mut rlm = std_ecu(
        "RLM",
        "Ride Level Control Module (Air Suspension)",
        "chassis",
        hs,
        0x7D3,
        0x7DB,
        vin,
        vec![],
    );
    rlm.uds_dids.insert(0x3B01, vec![0x00, 0x00, 0x01, 0x00]); // Normal ride height state
    // Corner heights: raw - 200 mm (normal ride height ~0..+5 mm relative to target datum)
    rlm.uds_dids.insert(0x3B03, 202u16.to_be_bytes().to_vec()); // FL corner height: +2 mm
    rlm.uds_dids.insert(0x3B04, 201u16.to_be_bytes().to_vec()); // FR corner height: +1 mm
    rlm.uds_dids.insert(0x3B05, 199u16.to_be_bytes().to_vec()); // RL corner height: -1 mm
    rlm.uds_dids.insert(0x3B06, 200u16.to_be_bytes().to_vec()); // RR corner height: 0 mm
    rlm.uds_dids.insert(0x3B07, 1340u16.to_be_bytes().to_vec()); // Gallery pressure: 1340 kPa (13.4 bar)
    rlm.uds_dids.insert(0xD11C, vec![86]); // Compressor motor temperature: 46 C (86 - 40)
    rlm.uds_dids.insert(0x3B3C, vec![0x01]); // Height mode: Normal
    rlm.uds_dids.insert(0x3B4D, vec![0x00]); // Terrain mode: General / Special Programs Off
    rlm.uds_dids.insert(0x3B70, vec![100]); // FL height sensor voltage: 2.50 V (100 * 0.025)
    rlm.uds_dids.insert(0x3B71, vec![101]); // FR height sensor voltage: 2.525 V
    rlm.uds_dids.insert(0x3B72, vec![99]); // RL height sensor voltage: 2.475 V
    rlm.uds_dids.insert(0x3B73, vec![100]); // RR height sensor voltage: 2.50 V
    rlm.uds_dids.insert(0xD11A, vec![0x00]);
    // Legacy L319/L322 RLM alias (0x747 -> 0x74F) kept for backwards compatibility
    let mut rlm_legacy = rlm.clone();
    rlm_legacy.short_name = "RLM_ALT".into();
    rlm_legacy.request_id = CanId::standard(0x747).unwrap();
    rlm_legacy.response_id = CanId::standard(0x74F).unwrap();

    // Rear Differential Control Module (RDCM): MY10+ L319 uses 0x795 -> 0x79D (OEM SDD verified)
    let mut rdcm = std_ecu(
        "RDCM",
        "Rear Differential Control Module",
        "drivetrain",
        hs,
        0x795,
        0x79D,
        vin,
        vec![],
    );
    rdcm.uds_dids.insert(0x1E88, vec![0x00, 0x00]);
    rdcm.uds_dids.insert(0x1E89, vec![0x00, 0x00]);
    rdcm.uds_dids.insert(0x1E8A, vec![94]); // Rear e-diff temp: 54 C (94 - 40)
    rdcm.uds_dids.insert(0xD11D, vec![47]); // Rear e-diff clutch temp: 54 C ((47 - 20) * 2)
    rdcm.uds_dids.insert(0xD11E, 0u16.to_be_bytes().to_vec()); // Clutch over-temp events: 0
    rdcm.uds_dids.insert(0xD11F, 0u16.to_be_bytes().to_vec()); // Motor over-temp events: 0
    rdcm.uds_dids.insert(0xD120, vec![0x00]);
    let mut rdcm_legacy = rdcm.clone();
    rdcm_legacy.short_name = "RDCM_ALT".into();
    rdcm_legacy.request_id = CanId::standard(0x793).unwrap();
    rdcm_legacy.response_id = CanId::standard(0x79B).unwrap();

    let mut abs = std_ecu(
        "ABS",
        "Anti-lock Braking System",
        "chassis",
        hs,
        0x760,
        0x768,
        vin,
        vec![],
    );
    // 4-corner wheel speeds (km/h) & steering angle (raw * 0.1 - 780 deg -> 0.0 deg = 7800)
    abs.uds_dids.insert(0x2B06, vec![0]);
    abs.uds_dids.insert(0x2B07, vec![0]);
    abs.uds_dids.insert(0x2B08, vec![0]);
    abs.uds_dids.insert(0x2B09, vec![0]);
    abs.uds_dids.insert(0x3302, 7800u16.to_be_bytes().to_vec());
    abs.uds_dids.insert(0xDD01, vec![0x01, 0xF7, 0xB9]); // ABS total distance: 128,953 km

    let mut tccm = std_ecu(
        "TCCM",
        "Transfer Case Control Module",
        "drivetrain",
        hs,
        0x761,
        0x769,
        vin,
        vec![],
    );
    tccm.uds_dids.insert(0xD11C, vec![82]); // Transfer case motor temp: 42 C (82 - 40)
    tccm.uds_dids.insert(0xD11F, 0u16.to_be_bytes().to_vec()); // Motor over-temp events: 0
    tccm.uds_dids.insert(0xD12A, vec![2]); // Adaptation count: 2
    tccm.uds_dids.insert(0x196C, 0u16.to_be_bytes().to_vec()); // Target torque: 0 Nm (parked)

    let mut pbm = std_ecu(
        "PBM",
        "Parking Brake Control Module",
        "chassis",
        hs,
        0x756,
        0x75E,
        vin,
        vec![],
    );
    pbm.uds_dids.insert(0x2B20, 4820u32.to_be_bytes().to_vec()); // Static EPB activations: 4,820
    pbm.uds_dids.insert(0x2B21, 3u32.to_be_bytes().to_vec()); // Dynamic emergency EPB activations: 3

    let mut atcm = std_ecu(
        "ATCM",
        "All Terrain Control Module",
        "chassis",
        hs,
        0x792,
        0x79A,
        vin,
        vec![],
    );
    atcm.uds_dids.insert(0x2A36, vec![0x01, 0xEE, 0x80]); // Normal high range: 126,592 km
    atcm.uds_dids.insert(0x2A37, vec![0x00, 0x06, 0xA4]); // Grass/Gravel/Snow: 1,700 km
    atcm.uds_dids.insert(0x2A38, vec![0x00, 0x01, 0xCE]); // Mud & Ruts: 462 km
    atcm.uds_dids.insert(0x2A39, vec![0x00, 0x00, 0xA5]); // Sand: 165 km
    atcm.uds_dids.insert(0x2A3A, vec![0x00, 0x00, 0x22]); // Rock Crawl: 34 km

    let mut bcm = std_ecu(
        "BCM",
        "Body Control Module (CJB)",
        "body",
        hs,
        0x726,
        0x72E,
        vin,
        vec![
            make_dtc("C1D21", 0x05, 0x28),
            make_dtc("B1B01", 0x87, 0x28),
            make_dtc("U0241", 0x00, 0x28),
            make_dtc("B1C44", 0x67, 0x28),
        ],
    );
    bcm.uds_dids.insert(0xFD2A, vec![0x00]); // Brake pedal released
    bcm.uds_dids.insert(0xDD09, vec![0x00]); // Vehicle speed: 0 km/h
    // Master 448-byte CCF (196B Main + 252B EUCD) via UDS 22 E3 0E
    bcm.uds_dids.insert(0xE30E, ccf.clone());
    // OEM L319 12V BMS, ambient & TPMS DIDs
    bcm.uds_dids.insert(0x4028, vec![84]); // 12V Battery SOC: 84%
    bcm.uds_dids.insert(0x4029, vec![61]); // 12V Battery temp: 21 C (61 - 40)
    bcm.uds_dids.insert(0x402A, vec![132]); // 12V Battery voltage: 12.60 V ((132 + 120) / 20)
    bcm.uds_dids.insert(0x402B, vec![126]); // 12V Battery current: -1 A (126 - 127)
    bcm.uds_dids.insert(0x4035, vec![62]); // Lowest recorded SOC: 62%
    bcm.uds_dids.insert(0x4027, 410u16.to_be_bytes().to_vec()); // Battery days in service: 410 days
    bcm.uds_dids.insert(0x4020, vec![1]); // Battery replacement resets: 1
    bcm.uds_dids.insert(0x4025, 2070u16.to_be_bytes().to_vec()); // Quiescent sleep current: 35.0 mA ((2070 - 2000) / 2)
    bcm.uds_dids.insert(0x401C, 125u16.to_be_bytes().to_vec()); // Cumulative sleep discharge: 2.50 Ah (125 / 50)
    bcm.uds_dids.insert(0x2A00, vec![0x11, 0x22, 0x33, 0x01]); // TPMS FL sensor ID
    bcm.uds_dids.insert(0x2A01, vec![0x11, 0x22, 0x33, 0x02]); // TPMS FR sensor ID
    bcm.uds_dids.insert(0x2A02, vec![0x11, 0x22, 0x33, 0x03]); // TPMS RR sensor ID
    bcm.uds_dids.insert(0x2A03, vec![0x11, 0x22, 0x33, 0x04]); // TPMS RL sensor ID
    bcm.uds_dids.insert(0x2A04, vec![0x11, 0x22, 0x33, 0x05]); // TPMS Spare sensor ID
    bcm.uds_dids.insert(0xC00B, vec![0u8; 56]); // Alarm recent events store (8 x 7B, all clear)
    bcm.uds_dids.insert(0xA494, vec![54]); // External ambient temp: 14 C (54 - 40)
    bcm.uds_dids.insert(0x4127, vec![0]); // Missing TPMS wheel units: 0
    bcm.uds_dids.insert(0xDD01, vec![0x01, 0xF7, 0xB9]); // BCM total distance: 128,953 km

    let mut vim = std_ecu(
        "VIM",
        "Vehicle Immobilizer Module",
        "security",
        hs,
        0x722,
        0x72A,
        vin,
        vec![],
    );
    vim.uds_dids.insert(0xFD02, vec![0x00, 0x8C]); // 2-byte response; byte 1 = 140 unlock cycles

    let mut gwm = std_ecu(
        "GWM",
        "Gateway Module (MY14+)",
        "body",
        hs,
        0x716,
        0x71E,
        vin,
        vec![],
    );
    gwm.uds_dids.insert(0xE30E, ccf);
    // MY14+ BMS DIDs hosted on GWM 0x716
    gwm.uds_dids.insert(0x4028, vec![84]);
    gwm.uds_dids.insert(0x4029, vec![61]);
    gwm.uds_dids.insert(0x402A, vec![132]);
    gwm.uds_dids.insert(0x4027, 410u16.to_be_bytes().to_vec());
    gwm.uds_dids.insert(0x4020, vec![1]);
    gwm.uds_dids.insert(0x4025, 2070u16.to_be_bytes().to_vec());
    gwm.uds_dids.insert(0x401C, 125u16.to_be_bytes().to_vec());

    let mut ipc = std_ecu(
        "IPC",
        "Instrument Cluster Control Module",
        "body",
        hs,
        0x720,
        0x728,
        vin,
        vec![],
    );
    // OEM Odo_Diag.bin / ADR-0024: IPC Odometer DID 0x61BB is 24-bit BE * 1 km (128,953 km)
    ipc.uds_dids.insert(0x61BB, vec![0x01, 0xF7, 0xB9]);
    ipc.uds_dids.insert(0xD111, vec![126]); // IPC supply voltage: 12.6 V (126 / 10)

    let ecus = vec![
        ecm,
        tcm,
        abs,
        std_ecu(
            "SRS",
            "Supplemental Inflatable Restraint System",
            "safety",
            hs,
            0x737,
            0x73F,
            vin,
            vec![],
        ),
        ipc,
        rlm,
        rlm_legacy,
        std_ecu(
            "SASM",
            "Steering Angle Sensor Module",
            "chassis",
            hs,
            0x797,
            0x79F,
            vin,
            vec![],
        ),
        std_ecu(
            "GSM",
            "Gear Shift Module",
            "drivetrain",
            hs,
            0x732,
            0x73A,
            vin,
            vec![],
        ),
        atcm,
        std_ecu(
            "HCM",
            "Headlamp Control Module",
            "lighting",
            hs,
            0x734,
            0x73C,
            vin,
            vec![],
        ),
        std_ecu(
            "OCS",
            "Occupant Classification System Module",
            "safety",
            hs,
            0x765,
            0x76D,
            vin,
            vec![],
        ),
        pbm,
        rdcm,
        rdcm_legacy,
        tccm,
        vim,
        gwm,
        bcm,
        // MS-CAN 125 kbps body & infotainment modules
        std_ecu(
            "DSM",
            "Driver's Seat Module",
            "comfort",
            ms,
            0x744,
            0x74C,
            vin,
            vec![],
        ),
        std_ecu(
            "FCIM",
            "Front Controls Interface Module (HVAC)",
            "hvac",
            ms,
            0x7A7,
            0x7AF,
            vin,
            vec![],
        ),
        std_ecu(
            "FCIMB",
            "Front Controls Interface Module B (Audio)",
            "infotainment",
            ms,
            0x7A8,
            0x7B0,
            vin,
            vec![],
        ),
        std_ecu(
            "HCMB",
            "Headlamp Control Module B",
            "lighting",
            ms,
            0x735,
            0x73D,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Heating Ventilation Air Conditioning Module",
            "hvac",
            ms,
            0x733,
            0x73B,
            vin,
            vec![],
        ),
        std_ecu(
            "RFA",
            "Keyless Vehicle Module",
            "security",
            ms,
            0x731,
            0x739,
            vin,
            vec![],
        ),
        std_ecu(
            "PAM",
            "Parking Assist Control Module",
            "adas",
            ms,
            0x736,
            0x73E,
            vin,
            vec![],
        ),
        std_ecu(
            "PDM",
            "Passenger's Door Module",
            "body",
            ms,
            0x741,
            0x749,
            vin,
            vec![],
        ),
        std_ecu(
            "DDM",
            "Driver's Door Module",
            "body",
            ms,
            0x740,
            0x748,
            vin,
            vec![make_dtc("B1163", 0x15, 0x09)], // Permanent left mirror heater
        ),
        std_ecu(
            "FCDIM",
            "Front Control/Display Interface Module",
            "infotainment",
            ms,
            0x7A5,
            0x7AD,
            vin,
            vec![make_dtc("B1D21", 0x13, 0x28)],
        ),
        std_ecu(
            "IPMB",
            "Image Processing Module B (Surround Cameras)",
            "adas",
            ms,
            0x7B1,
            0x7B9,
            vin,
            vec![
                make_dtc("B12BE", 0x31, 0x28),
                make_dtc("B12BE", 0x49, 0x28),
                make_dtc("B12C0", 0x31, 0x28),
            ],
        ),
        std_ecu(
            "AAM",
            "Audio Amplifier Module",
            "infotainment",
            ms,
            0x782,
            0x78A,
            vin,
            vec![],
        ),
        std_ecu(
            "ACM",
            "Audio Front Control Module",
            "infotainment",
            ms,
            0x727,
            0x72F,
            vin,
            vec![],
        ),
        std_ecu(
            "SRM",
            "Satellite Audio Unit Module",
            "infotainment",
            ms,
            0x783,
            0x78B,
            vin,
            vec![],
        ),
        std_ecu(
            "DABM",
            "Digital Audio Broadcast Module",
            "infotainment",
            ms,
            0x784,
            0x78C,
            vin,
            vec![make_dtc("B1D21", 0x13, 0x28)],
        ),
        std_ecu(
            "NCM",
            "Navigation Control Module",
            "infotainment",
            ms,
            0x748,
            0x750,
            vin,
            vec![make_dtc("B1D21", 0x13, 0x28)],
        ),
        std_ecu(
            "REM",
            "Rear Entertainment Control Module",
            "infotainment",
            ms,
            0x7A6,
            0x7AE,
            vin,
            vec![make_dtc("B125E", 0x98, 0x28), make_dtc("B125F", 0x98, 0x28)],
        ),
        std_ecu(
            "TVM",
            "Television Module",
            "infotainment",
            ms,
            0x785,
            0x78D,
            vin,
            vec![make_dtc("B1D21", 0x13, 0x28)],
        ),
    ];

    VehicleEmulator::new(
        Brand::Jlr,
        "Land Rover Discovery 4 / LR4 5.0 V8",
        2012,
        vin,
        hs,
        ecus,
    )
}

/// 2014 Toyota Prius+ / Prius V (ZVW40, 2ZR-FXE Hybrid Synergy Drive).
fn build_toyota_prius_plus() -> VehicleEmulator {
    let vin = "JTDZN3EU8E3000002";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;

    let mut ecm = std_ecu(
        "ECM",
        "Engine Control Module (2ZR-FXE)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(1150, 82, 0, 14100);

    let mut hv = std_ecu(
        "HV_ECU",
        "Hybrid Vehicle Control ECU",
        "hybrid",
        hs,
        0x7E2,
        0x7EA,
        vin,
        vec![],
    );
    hv.responds_to_obd_functional = true;
    hv.mode01_pids
        .insert(0x0C, (1150u16 * 4).to_be_bytes().to_vec());
    hv.mode01_pids.insert(0x42, 14100u16.to_be_bytes().to_vec());
    hv.mode01_pids.insert(0x5B, vec![160]); // Standard OBD-II HV Battery Remaining (~62.7% = 160*100/255)
    // Hybrid SOC (~62.5% = 0xA0/255) & HV pack voltage (208.0V = 2080 * 0.1V)
    hv.uds_dids.insert(0x0101, vec![0xA0, 0x08, 0x20]);

    let mut hv_bat = std_ecu(
        "HV_BAT",
        "HV Battery Pack ECU (Li-Ion)",
        "hybrid",
        hs,
        0x7E3,
        0x7EB,
        vin,
        vec![],
    );
    hv_bat
        .uds_dids
        .insert(0x0181, vec![0x0E, 0xD8, 0x0E, 0xDC, 0x0E, 0xDA]); // Block voltages

    // Authentic Toyota CAN gateway / diagnostic hub (0x700 -> 0x708, probed by Toyota_ReadVinCode_CAN)
    let mut gw = std_ecu(
        "GW",
        "Toyota Network Gateway ECU",
        "gateway",
        hs,
        0x700,
        0x708,
        vin,
        vec![],
    );
    gw.uds_dids.insert(0x0103, vec![0x00, 0x02, 0x98, 0x10]); // Odometer: 170,000 km
    gw.uds_dids.insert(0x1002, 11550u16.to_be_bytes().to_vec()); // 12V aux (~14.10 V)
    gw.uds_dids.insert(0x1041, vec![195]); // Coolant temp at ignition (~81.9 C)
    gw.uds_dids.insert(0x1046, vec![60]); // Cooling fan duty (~30%)

    let ecus = vec![
        ecm,
        hv,
        hv_bat,
        gw,
        std_ecu(
            "ABS",
            "ABS / VSC / Regenerative Brake ECU",
            "chassis",
            hs,
            0x7B0,
            0x7B8,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag SRS Control Module",
            "safety",
            hs,
            0x780,
            0x788,
            vin,
            vec![],
        ),
        std_ecu(
            "BCM",
            "Main Body ECU",
            "body",
            hs,
            0x750,
            0x758,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Combination Meter",
            "body",
            hs,
            0x7C0,
            0x7C8,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Air Conditioning Amplifier",
            "hvac",
            hs,
            0x7C4,
            0x7CC,
            vin,
            vec![],
        ),
        std_ecu(
            "TPMS",
            "Tire Pressure / Smart Key ECU",
            "chassis",
            hs,
            0x7A2,
            0x7AA,
            vin,
            vec![],
        ),
        std_ecu(
            "ADAS",
            "Pre-Collision Radar / Front Camera",
            "adas",
            hs,
            0x7D2,
            0x7DA,
            vin,
            vec![],
        ),
        // Real-car ADAS / EPS / DSU ECUs verified against commaai/opendbc (MIT)
        std_ecu(
            "EPS",
            "Electric Power Steering ECU",
            "chassis",
            hs,
            0x7A1,
            0x7A9,
            vin,
            vec![],
        ),
        std_ecu(
            "DSU",
            "Driving Support Unit",
            "adas",
            hs,
            0x791,
            0x799,
            vin,
            vec![],
        ),
        std_ecu(
            "VSC",
            "Vehicle Stability Control Secondary",
            "chassis",
            hs,
            0x7D1,
            0x7D9,
            vin,
            vec![],
        ),
    ];

    let mut veh = VehicleEmulator::new(
        Brand::Toyota,
        "Toyota Prius+ / Prius V (ZVW40)",
        2014,
        vin,
        hs,
        ecus,
    );

    // Toyota P4/P5 Customize & LDS discovery tables (verified against Toyota V33.20 SetLink/Filter/Service):
    // - UDS 22 2000/2100/2200/2300 (& GW 22 0100): 32-byte (256-bit) supported-DID bitmaps
    // - KWP-over-CAN 0xA8 0x03 (Customize) & 0xA8 0x01 (LDS): TLV `[pid, len, mask_bytes...]`
    let a8_03_groups: &[(u8, usize)] = &[
        (0x01, 1),
        (0x02, 1),
        (0x03, 1),
        (0x05, 1),
        (0x09, 1),
        (0x0B, 1),
        (0x13, 1),
        (0x15, 1),
        (0x16, 1),
        (0x18, 1),
        (0x1B, 1),
        (0x26, 1),
        (0x2F, 1),
        (0x33, 2),
        (0x34, 1),
        (0x35, 1),
        (0x36, 5),
        (0x38, 1),
        (0x3F, 1),
        (0x41, 2),
        (0x42, 6),
        (0x44, 11),
        (0x4B, 1),
        (0x5D, 9),
        (0x61, 1),
        (0x62, 2),
        (0x6C, 1),
        (0x78, 1),
        (0x84, 3),
        (0x96, 1),
        (0x98, 1),
        (0xAB, 1),
        (0xC2, 1),
        (0xC4, 1),
        (0xDA, 1),
        (0xF1, 1),
        (0xFD, 1),
    ];
    let mut a8_03_tlv = Vec::new();
    for &(pid, len) in a8_03_groups {
        a8_03_tlv.push(pid);
        a8_03_tlv.push(len as u8);
        a8_03_tlv.extend(core::iter::repeat_n(0xFFu8, len));
    }
    let a8_01_groups: &[(u8, usize)] = &[
        (0x01, 12),
        (0x02, 2),
        (0x03, 10),
        (0x06, 5),
        (0x07, 4),
        (0x09, 6),
        (0x0A, 6),
        (0x0B, 6),
        (0x0C, 2),
        (0x20, 4),
        (0x21, 9),
    ];
    let mut a8_01_tlv = Vec::new();
    for &(pid, len) in a8_01_groups {
        a8_01_tlv.push(pid);
        a8_01_tlv.push(len as u8);
        a8_01_tlv.extend(core::iter::repeat_n(0xFFu8, len));
    }
    for ecu in &mut veh.ecus {
        for &did in &[0x2000u16, 0x2100, 0x2200, 0x2300] {
            ecu.dids.entry(did).or_insert_with(|| vec![0xFFu8; 32]);
        }
        if ecu.cfg.short_name == "GW" {
            ecu.dids.entry(0x0100).or_insert_with(|| vec![0xFFu8; 32]);
        }
        ecu.toyota_a8.insert(0x01, a8_01_tlv.clone());
        ecu.toyota_a8.insert(0x03, a8_03_tlv.clone());
        for &(pid, len) in a8_03_groups {
            ecu.kwp_locals
                .entry(pid)
                .or_insert_with(|| vec![0x00u8; len]);
        }
        if matches!(ecu.cfg.short_name.as_str(), "ECM" | "ADAS") {
            // Toyota KWP 21 C1 ECU variant/calibration identification block
            ecu.kwp_locals
                .entry(0xC1)
                .or_insert_with(|| b"89661-47470\0".to_vec());
        }
    }

    // Seed authentic ZVW40 Prius+ Dr. Prius / Hybrid Assistant KWP 0x21 live telemetry blocks
    if let Some(hv_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "HV_ECU") {
        // 0x21 0x61: MG1 temp (44C -> 84), after IG-ON (42C -> 82), max (46C -> 86), MG1 RPM (1600 -> 1600+16383)
        let mg1_rpm = (1600i32 + 16383) as u16;
        hv_ecu
            .kwp_locals
            .insert(0x61, vec![84, 82, 86, (mg1_rpm >> 8) as u8, mg1_rpm as u8]);
        // 0x21 0x62: MG2 temp (41C -> 81), after IG-ON (40C -> 80), max (43C -> 83), MG2 RPM (0 -> 16383)
        let mg2_rpm = 16383u16;
        hv_ecu
            .kwp_locals
            .insert(0x62, vec![81, 80, 83, (mg2_rpm >> 8) as u8, mg2_rpm as u8]);
        // 0x21 0x67: MG1 torque (u16 / 8 - 4096 Nm -> 32768 = 0.0 Nm)
        hv_ecu
            .kwp_locals
            .insert(0x67, 32768u16.to_be_bytes().to_vec());
        // 0x21 0x70 / 0x71: MG1 & MG2 Inverter temps (38C -> 78, 37C -> 77)
        hv_ecu.kwp_locals.insert(0x70, vec![78, 76, 80, 0x01]);
        hv_ecu.kwp_locals.insert(0x71, vec![77, 75, 79, 0x01]);
        // 0x21 0x74: Boost converter upper/lower temps (39C/38C)
        hv_ecu.kwp_locals.insert(0x74, vec![79, 78, 77, 81]);
        // 0x21 0x75: Inverter water pump running + RPM (2400 RPM) + inverter coolant (36C -> 76)
        hv_ecu
            .kwp_locals
            .insert(0x75, vec![0x10, (2400u16 >> 8) as u8, 2400u16 as u8, 76]);
        // 0x21 0x7D: A/C compressor power (d[2] * 50 W -> 10 = 500 W)
        hv_ecu.kwp_locals.insert(0x7D, vec![0x00, 0x00, 10]);
        // 0x21 0x81: 14 HV battery block voltages V01..V14 (u16 BE: raw * 79.99 / 65535 V -> ~14.85..14.95 V/block)
        let mut blk_v = Vec::with_capacity(28);
        for b in 0..14u16 {
            let raw_v: u16 = 12165 + (b % 5) * 14; // ~14.85..14.92 V -> pack ~208.4 V
            blk_v.push((raw_v >> 8) as u8);
            blk_v.push((raw_v & 0xFF) as u8);
        }
        hv_ecu.kwp_locals.insert(0x81, blk_v);
        // 0x21 0x87: HV battery intake temp + TB1/TB2/TB3 (raw * 255.9 / 65535 - 50 -> ~24.5..26.5 C)
        let mut blk_t = Vec::with_capacity(8);
        for raw_t in [19070u16, 19450, 19620, 19480] {
            blk_t.push((raw_t >> 8) as u8);
            blk_t.push((raw_t & 0xFF) as u8);
        }
        hv_ecu.kwp_locals.insert(0x87, blk_t);
        // 0x21 0x8A: HV battery pack current (queried by Prius Doctor on 0x7DF: u16/100 - 327.68 -> 0x7F06 = -2.50 A)
        hv_ecu.kwp_locals.insert(0x8A, vec![0x7F, 0x06]);
        // 0x21 0x8E: HV cooling fan speed (raw / 2 -> 70 = 35.0%) & relay ON (2-way verified: priuscan MIT + OBDb)
        hv_ecu.kwp_locals.insert(0x8E, vec![70, 0x01]);
        // 0x21 0x92: 15-byte Gen3/ZVW40 block summary (Min V=12165 @ 0-based blk 0 (#1), Max V=12221 @ blk 4 (#5), Blocks=14)
        hv_ecu.kwp_locals.insert(
            0x92,
            vec![0x2F, 0x85, 0, 0x2F, 0xBD, 4, 14, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        // 0x21 0x95: 14 HV battery block internal resistances R01..R14 (mOhm: 21..24 mOhm healthy!)
        hv_ecu.kwp_locals.insert(
            0x95,
            vec![21, 22, 22, 23, 21, 22, 23, 24, 22, 21, 22, 23, 22, 21],
        );
        // 0x21 0x98: Pack current (u16/100 - 327.68 -> 0x7F06 = -2.50 A), discharge limit (d[2]/2 - 64 -> 182 = 27.0 kW),
        //            charge limit (d[3]/2 - 64 -> 178 = 25.0 kW), delta-SOC (2-way verified: priuscan MIT + OBDb)
        hv_ecu
            .kwp_locals
            .insert(0x98, vec![0x7F, 0x06, 182, 178, 1]);
        // 0x21 0x9B: ECU control mode + cooling fan mode
        hv_ecu.kwp_locals.insert(0x9B, vec![0x02, 0x03]);
        // 0x21 0xC3: MG2 RPM (0), MG2 torque (0), Regen torque (0)
        hv_ecu
            .kwp_locals
            .insert(0xC3, vec![0x3F, 0xFF, 0x7F, 0xFF, 0, 0]);
        // 0x21 0xE1: Current & history DTC counts
        hv_ecu.kwp_locals.insert(0xE1, vec![0x00, 0x00]);
    }
    if let Some(ecm_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "ECM") {
        // Real Toyota ECM does NOT answer 0x21 0x81 with ASCII VIN (prevents collision with HV_ECU 0x21 0x81 on 0x7DF!)
        ecm_ecu.kwp_vin_fallback = false;
        // Verified against priuscan (MIT): 0x21 0x3C injector ml/us, 0x21 0x49 actual engine torque
        ecm_ecu
            .kwp_locals
            .insert(0x3C, vec![0x00, 0x80, 0x09, 0xC4]);
        ecm_ecu
            .kwp_locals
            .insert(0x49, vec![0x00, 0x00, 0x00, 0x80, 0x20]);
    }
    if let Some(bat_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "HV_BAT") {
        // 0x21 0xCE: HV Battery SOC (62.5% -> 125 / 2), pack current, block 1-2 V
        bat_ecu
            .kwp_locals
            .insert(0xCE, vec![125, 0x7F, 0x06, 0x2F, 0x85, 0x2F, 0x93]);
        // 0x21 0xCF: Intake temp, fan V (6.5V -> 65), aux 12V (14.1V -> 141), charge limit (25 kW)
        bat_ecu
            .kwp_locals
            .insert(0xCF, vec![0x4A, 0x7E, 65, 141, 25]);
        // 0x21 0xD0: HV battery block count (14) + low/inhibit/high timers
        bat_ecu.kwp_locals.insert(0xD0, vec![14, 0, 0, 0, 0, 0, 0]);
    }
    if let Some(hvac_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "HVAC") {
        // Verified against priuscan (MIT): cabin 22.0C, ambient 19.7C, solar, setpoint 21.0C, blower, compressor 1200 rpm, evap 7.05C, pressure
        hvac_ecu.kwp_locals.insert(0x21, vec![114]);
        hvac_ecu.kwp_locals.insert(0x22, vec![123]);
        hvac_ecu.kwp_locals.insert(0x24, vec![40]);
        hvac_ecu.kwp_locals.insert(0x29, vec![60]);
        hvac_ecu.kwp_locals.insert(0x3C, vec![80]);
        hvac_ecu
            .kwp_locals
            .insert(0x49, 1200u16.to_be_bytes().to_vec());
        hvac_ecu.kwp_locals.insert(0x4B, vec![105]);
        hvac_ecu.kwp_locals.insert(0x53, vec![90]);
        // Hardware-verified ZVW40 Climate Control A8 03 customize masks + defaults
        hvac_ecu.toyota_a8.insert(
            0x03,
            vec![
                0x81, 0x04, 0x80, 0x00, 0x05, 0x0C, 0x82, 0x04, 0xFE, 0xF8, 0x00, 0x00, 0x84, 0x04,
                0x00, 0x00, 0x01, 0x00,
            ],
        );
        hvac_ecu.kwp_locals.insert(0x81, vec![0x00, 0x04, 0x08]);
        hvac_ecu.kwp_locals.insert(0x82, vec![0x10, 0x20]);
        hvac_ecu.kwp_locals.insert(0x84, vec![0x01]);
    }
    if let Some(ipc_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "IPC") {
        // Hardware-verified ZVW40 Combination Meter (0x7C0) A8 03 customize masks + defaults
        ipc_ecu.toyota_a8.insert(
            0x03,
            vec![
                0xA1, 0x01, 0x38, 0xA7, 0x01, 0xE0, 0xAC, 0x01, 0xC0, 0xAE, 0x01, 0xC0,
            ],
        );
        ipc_ecu.kwp_locals.insert(0xA1, vec![0x18]);
        ipc_ecu.kwp_locals.insert(0xA7, vec![0x60]);
        ipc_ecu.kwp_locals.insert(0xAC, vec![0x40]);
        ipc_ecu.kwp_locals.insert(0xAE, vec![0x00]);
    }
    // Hardware-verified Toyota 0x750 -> 0x758 Extended ISO-TP Body ECUs (Main Body 0x40, Smart Key 0xB5)
    {
        let mut main_body = crate::ecu::EcuNode::from_config(std_ecu(
            "MAIN_BODY",
            "Main Body ECU (0x750:40)",
            "body",
            hs,
            0x750,
            0x758,
            vin,
            vec![],
        ));
        main_body.ext_addr = Some(0x40);
        main_body.toyota_a8.insert(
            0x03,
            vec![
                0x11, 0x04, 0x00, 0x00, 0x00, 0x00, 0x12, 0x04, 0xF8, 0x60, 0x00, 0x00, 0x14, 0x04,
                0x8A, 0x03, 0x00, 0xF0,
            ],
        );
        main_body.kwp_locals.insert(0x12, vec![0x78, 0x60]);
        main_body.kwp_locals.insert(0x14, vec![0x8A, 0x00, 0x00]);
        for &did in &[0x2000u16, 0x2100, 0x2200, 0x2300] {
            main_body
                .dids
                .entry(did)
                .or_insert_with(|| vec![0xFFu8; 32]);
        }
        veh.ecus.push(main_body);

        let mut smart_key = crate::ecu::EcuNode::from_config(std_ecu(
            "SMART_KEY",
            "Certification / Smart Key ECU (0x750:B5)",
            "body",
            hs,
            0x750,
            0x758,
            vin,
            vec![],
        ));
        smart_key.ext_addr = Some(0xB5);
        smart_key.toyota_a8.insert(
            0x03,
            vec![
                0x11, 0x06, 0x3C, 0x30, 0x00, 0x00, 0x00, 0x00, 0x12, 0x06, 0x20, 0xF0, 0x00, 0x00,
                0x00, 0x00,
            ],
        );
        smart_key.kwp_locals.insert(0x11, vec![0x18, 0x00]);
        smart_key.kwp_locals.insert(0x12, vec![0x20, 0xF0]);
        for &did in &[0x2000u16, 0x2100, 0x2200, 0x2300] {
            smart_key
                .dids
                .entry(did)
                .or_insert_with(|| vec![0xFFu8; 32]);
        }
        veh.ecus.push(smart_key);
    }
    if let Some(abs_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "ABS") {
        // 3-way verified (priuscan MIT + OBDb Toyota-Prius-v + Car Scanner):
        abs_ecu.kwp_locals.insert(0x03, vec![0, 0, 0, 0]); // 4-corner wheel speeds
        abs_ecu.kwp_locals.insert(0x05, vec![0x80, 0x80]); // Deceleration sensors 1 & 2 (~0 m/s^2)
        abs_ecu.kwp_locals.insert(0x06, vec![0x80, 0x80]); // Yaw rate sensors 1 & 2 (0 deg/s)
        abs_ecu.kwp_locals.insert(0x07, vec![51]); // Brake MC / wheel cylinder pressure (1.00 V)
        abs_ecu.kwp_locals.insert(0x1D, vec![0x00]); // Reservoir warning / main idle switches
        abs_ecu.kwp_locals.insert(0x1F, vec![0x00]); // Stop light / parking brake switches
        abs_ecu.kwp_locals.insert(0x21, vec![0x00]); // Vehicle speed (0 km/h)
        abs_ecu.kwp_locals.insert(0x3C, vec![0x00]); // Stop light relay
        abs_ecu.kwp_locals.insert(0x3D, vec![0x00]); // ABS/Brake/Slip/Buzzer/ECB warning flags
        abs_ecu
            .kwp_locals
            .insert(0x47, vec![0x80, 0x80, 0x80, 0x80, 0x80]); // G-sensor + yaw + steer
    }
    veh
}

/// 2019 Nissan Leaf ZE1 (40 kWh Li-Ion) — full 15-ECU EV architecture with OVMS-3 (MIT) &
/// LeafSpy Pro byte-accurate LBC (`0x79B->0x7BB`) and VCM/Charger (`0x797->0x79A`) telemetry.
fn build_nissan() -> VehicleEmulator {
    let vin = "SJNFAAZE1U0000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Nissan Leaf ZE1 VCM / OBD Gateway",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0420", 0x00, 0x08)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(720, 88, 0, 14150);
    ecm.mode01_pids.insert(0x5B, vec![195]); // HV Battery remaining ~76.5%

    let mut lbc = std_ecu(
        "LBC",
        "Lithium-Ion Battery Controller (40kWh ZE1)",
        "hybrid",
        hs,
        0x79B,
        0x7BB,
        vin,
        vec![],
    );
    lbc.uds_dids.insert(0x1201, vec![0x22, 0xF1]); // SOH 89.45%
    // Extended LBC UDS 0x22 DIDs polled by LeafSpy Lite/Pro (temperatures/voltages/status)
    for (did, val) in [
        (0x1110u16, vec![0x00, 0x00]),
        (0x1111, vec![0x00, 0x00]),
        (0x1112, vec![0x00, 0x00]),
        (0x1121, vec![0x00, 0x00]),
        (0x1122, vec![0x00, 0x00]),
        (0x1123, vec![0x00, 0x00]),
        (0x1124, vec![0x00, 0x00]),
        (0x1131, vec![0x00, 0x00]),
        (0x1142, vec![0x00, 0x00]),
    ] {
        lbc.uds_dids.insert(did, val);
    }

    let mut charger = std_ecu(
        "CHARGER",
        "VCM / On-Board Charger Hub (ZE1)",
        "hybrid",
        hs,
        0x797,
        0x79A,
        vin,
        vec![],
    );
    // Exact OVMS-3 (MIT) + real 2019 ZE1 capture VCM/Charger UDS 0x22 DIDs
    charger.uds_dids.insert(0x1103, vec![178]); // 12V battery voltage: 178 / 12.5 = 14.24 V
    charger.uds_dids.insert(0x1146, vec![0x00, 0x00]); // Motor power: 0 W
    charger.uds_dids.insert(0x114E, vec![0x02]); // Charge status
    charger.uds_dids.insert(0x1151, vec![2]); // A/C + PTC power: 2 * 250 = 500 W
    charger.uds_dids.insert(0x1152, vec![1]); // Aux equipment power: 1 * 100 = 100 W
    charger.uds_dids.insert(0x1156, vec![0x01]); // Gear: Park (1)
    charger.uds_dids.insert(0x115D, vec![0x8F]); // VCM status byte
    charger
        .uds_dids
        .insert(0x1202, 720_000u32.to_be_bytes().to_vec()); // Lifetime Ignition-ON: 2000.0 h (10s ticks)
    charger
        .uds_dids
        .insert(0x1203, 42u16.to_be_bytes().to_vec()); // Quick Charges (CHAdeMO): 42
    charger
        .uds_dids
        .insert(0x1205, 892u16.to_be_bytes().to_vec()); // L1/L2 AC Charges: 892
    charger
        .uds_dids
        .insert(0x1210, 4_200_000u32.to_be_bytes().to_vec()); // Lifetime energy/usage accumulator
    charger
        .uds_dids
        .insert(0x1211, 2_160_000u32.to_be_bytes().to_vec()); // Lifetime 12V-awake: 6000.0 h (10s ticks)
    charger.uds_dids.insert(0x121A, 0u16.to_be_bytes().to_vec()); // VCM Vehicle Speed: 0.0 km/h
    charger.uds_dids.insert(0x1234, vec![0x02]); // Charger status
    charger.uds_dids.insert(0x1236, vec![0x00, 0x3D]); // Charger temp
    charger
        .uds_dids
        .insert(0x124E, vec![0x00, 0x72, 0x00, 0x98]); // VCM telemetry block (Leaf_2011_ZE0_Messages_VCM + LeafSpy)
    charger.uds_dids.insert(0x1255, vec![0x00, 0x00]); // Traction motor RPM: 0
    charger.uds_dids.insert(0x125C, b"K7R20164\0\0".to_vec()); // VCM calibration/pairing ID (real ZE1)
    charger.uds_dids.insert(0x1261, vec![0x00]); // A/C est power
    charger.uds_dids.insert(0x1262, vec![0x00]); // PTC est power
    charger.uds_dids.insert(0x1304, vec![0x80, 0xFE]); // Power switch ON
    charger.uds_dids.insert(0x1318, vec![0x08, 0xC8]); // ECO mode state
    charger.uds_dids.insert(0x131A, vec![0x00, 0x14]); // e-Pedal mode state
    charger.uds_dids.insert(0x132A, vec![0x00, 0x60]); // VCM telemetry
    charger
        .uds_dids
        .insert(0x1183, (-384i16).to_be_bytes().to_vec()); // 12V battery current: -1.50 A (-384/256)

    let mut inverter = std_ecu(
        "INVERTER",
        "EM57 Traction Motor Inverter",
        "hybrid",
        hs,
        0x784,
        0x78C,
        vin,
        vec![],
    );
    inverter.uds_dids.insert(0x1121, vec![0x4C]); // Inverter board temp (36 C)
    inverter.uds_dids.insert(0x1122, vec![0x7B]); // Inverter board lifetime max (83 C)
    inverter.uds_dids.insert(0x1123, vec![0x1C]); // Inverter board lifetime min (-12 C)
    inverter.uds_dids.insert(0x1125, vec![0x48]); // Motor stator temp (32 C)
    inverter.uds_dids.insert(0x1129, vec![0x35]); // IGBT live temp (13 C)
    inverter.uds_dids.insert(0x112A, vec![0x65]); // IGBT lifetime max (61 C)
    inverter.uds_dids.insert(0x112B, vec![0x1B]); // IGBT lifetime min (-13 C)
    inverter.uds_dids.insert(0x112D, vec![0x58]); // Motor stator temp live (48 C)
    inverter.uds_dids.insert(0x112E, vec![0x9E]); // Motor stator lifetime peak (118 C)
    inverter.uds_dids.insert(0x112F, vec![0x55]); // Motor stator secondary temp (45 C)
    inverter.uds_dids.insert(0x1131, vec![0x4A]); // IGBT temp (34 C)
    inverter
        .uds_dids
        .insert(0x1222, 754u16.to_be_bytes().to_vec()); // HV DC-Link Voltage: 377.0 V (raw / 2)
    inverter.uds_dids.insert(0x1225, vec![0x00, 0x00]); // Motor torque / phase
    inverter.uds_dids.insert(0x122A, vec![0x00, 0x00]); // Motor RPM

    let mut abs = std_ecu(
        "ABS",
        "ABS / VDC / Regenerative Brake Actuator",
        "chassis",
        hs,
        0x740,
        0x760,
        vin,
        vec![],
    );
    abs.uds_dids.insert(0x1102, vec![0]); // FL integer km/h
    abs.uds_dids.insert(0x1103, vec![0]); // FR integer km/h
    abs.uds_dids.insert(0x1104, vec![0]); // RL integer km/h
    abs.uds_dids.insert(0x1105, vec![0]); // RR integer km/h
    abs.uds_dids.insert(0x1118, vec![0xB7]); // ABS supply voltage (~14.3 V)
    abs.uds_dids.insert(0x1208, 0u16.to_be_bytes().to_vec()); // Steering angle 0.0 deg
    abs.uds_dids.insert(0x1209, 0u16.to_be_bytes().to_vec()); // Brake MC pressure
    abs.uds_dids.insert(0x120C, 0u16.to_be_bytes().to_vec()); // FL wheel speed (raw / 200 km/h)
    abs.uds_dids.insert(0x120D, 0u16.to_be_bytes().to_vec()); // FR wheel speed
    abs.uds_dids.insert(0x120E, 0u16.to_be_bytes().to_vec()); // RL wheel speed
    abs.uds_dids.insert(0x120F, 0u16.to_be_bytes().to_vec()); // RR wheel speed

    let mut meter = std_ecu(
        "METER",
        "Combination Meter (ZE1 Dash)",
        "body",
        hs,
        0x743,
        0x763,
        vin,
        vec![],
    );
    meter.uds_dids.insert(0x0E00, 0u16.to_be_bytes().to_vec()); // Cluster speed (raw / 100 km/h)
    meter.uds_dids.insert(0x0E01, vec![0x00, 0xFC, 0x58]); // Odometer: 64,600 km
    meter.uds_dids.insert(0x0E25, vec![145]); // TPMS FR: 249.9 kPa (~2.50 bar)
    meter.uds_dids.insert(0x0E26, vec![144]); // TPMS FL: 248.2 kPa (~2.48 bar)
    meter.uds_dids.insert(0x0E27, vec![146]); // TPMS RR: 251.7 kPa (~2.52 bar)
    meter.uds_dids.insert(0x0E28, vec![145]); // TPMS RL: 249.9 kPa (~2.50 bar)
    meter.uds_dids.insert(0x0E2E, 240u16.to_be_bytes().to_vec()); // Estimated range remaining: 240 km
    meter.uds_dids.insert(0xF012, vec![0x01, 0x00]); // Meter display config
    let mut soc_dash = vec![0u8; 15];
    soc_dash[14] = 77; // Dash SOC 77% (at bit offset 112 = byte 14)
    meter.uds_dids.insert(0x0E2D, soc_dash);

    let mut tcu = std_ecu(
        "TCU",
        "Telematics Control Unit / TPMS Hub",
        "infotainment",
        hs,
        0x758,
        0x778,
        vin,
        vec![],
    );
    tcu.uds_dids.insert(0x0201, vec![144]); // FL 36.0 psi (144 / 4)
    tcu.uds_dids.insert(0x0202, vec![145]); // FR 36.25 psi
    tcu.uds_dids.insert(0x0203, vec![146]); // RR 36.5 psi
    tcu.uds_dids.insert(0x0204, vec![145]); // RL 36.25 psi
    tcu.uds_dids.insert(
        0x1510,
        vec![
            0x0D, 0x00, 0x00, 0x01, 0x0D, 0x00, 0x00, 0x02, 0x0D, 0x00, 0x00, 0x03, 0x0D, 0x00,
            0x00, 0x04,
        ],
    ); // 4x4-byte TPMS sensor IDs (real ZE1 format, synthetic IDs)

    let mut radar = std_ecu(
        "RADAR",
        "ProPILOT Front Radar",
        "adas",
        hs,
        0x723,
        0x735,
        vin,
        vec![],
    );
    radar.uds_dids.insert(0x0100, vec![0]); // Ego speed (km/h)
    radar.uds_dids.insert(0x0101, 0u16.to_be_bytes().to_vec()); // Yaw rate 0.0 deg/s
    for did in [0x0103u16, 0x0104, 0x0105, 0x0106] {
        radar.uds_dids.insert(did, 0u16.to_be_bytes().to_vec()); // 4-wheel speeds (raw / 200 km/h)
    }
    radar
        .uds_dids
        .insert(0x0107, 1200u16.to_be_bytes().to_vec()); // Radar distance 120.0 m
    radar.uds_dids.insert(0x0108, 0i16.to_be_bytes().to_vec()); // Target relative speed 0.0 m/s
    radar.uds_dids.insert(0x0110, 0u16.to_be_bytes().to_vec()); // Steering angle 0.0 deg

    let ecus = vec![
        ecm,
        std_ecu(
            "TCM",
            "Reduction Gear / Shift-by-Wire Controller",
            "powertrain",
            hs,
            0x7E1,
            0x7E9,
            vin,
            vec![],
        ),
        lbc,
        charger,
        inverter,
        abs,
        std_ecu(
            "BCM",
            "Body Control Module",
            "body",
            hs,
            0x745,
            0x765,
            vin,
            vec![],
        ),
        meter,
        std_ecu(
            "HVAC",
            "Heat Pump Climate Control Module",
            "hvac",
            hs,
            0x744,
            0x764,
            vin,
            vec![],
        ),
        std_ecu(
            "MULTI_AV",
            "Multi AV / Infotainment Head Unit",
            "infotainment",
            hs,
            0x747,
            0x767,
            vin,
            vec![],
        ),
        std_ecu(
            "VSP",
            "Vehicle Sound for Pedestrians (ZE1)",
            "body",
            hs,
            0x73F,
            0x761,
            vin,
            vec![],
        ),
        std_ecu(
            "VSP_ALT",
            "VSP Secondary / Acoustic Module",
            "body",
            hs,
            0x749,
            0x74A,
            vin,
            vec![],
        ),
        std_ecu(
            "OBC",
            "On-Board Charger / Power Delivery Module",
            "hybrid",
            hs,
            0x792,
            0x793,
            vin,
            vec![],
        ),
        tcu,
        // Real-hardware-verified 29-ECU Leaf ZE1 topology (live census 0x700..0x7DF)
        std_ecu(
            "EPS",
            "Electric Power Steering ECU",
            "chassis",
            hs,
            0x742,
            0x762,
            vin,
            vec![],
        ),
        std_ecu(
            "ADAS_CAM",
            "ProPILOT Forward Lane Camera",
            "adas",
            hs,
            0x707,
            0x727,
            vin,
            vec![],
        ),
        radar,
        std_ecu(
            "E_ACT",
            "Electric Driven Intelligent Brake Booster (E-ACT)",
            "chassis",
            hs,
            0x70C,
            0x700,
            vin,
            vec![],
        ),
        std_ecu(
            "STRG_INT",
            "Steering / Driver Assist Interface",
            "adas",
            hs,
            0x70E,
            0x70F,
            vin,
            vec![],
        ),
        std_ecu(
            "BSW_L",
            "Rear Blind-Spot Radar Left (BSW/RCTA)",
            "adas",
            hs,
            0x73D,
            0x73E,
            vin,
            vec![],
        ),
        std_ecu(
            "BSW_R",
            "Rear Blind-Spot Radar Right (BSW/RCTA)",
            "adas",
            hs,
            0x7D4,
            0x7D5,
            vin,
            vec![],
        ),
        std_ecu(
            "PROPILOT",
            "ProPILOT / ICC ADAS Master Controller",
            "adas",
            hs,
            0x7CA,
            0x7DA,
            vin,
            vec![],
        ),
        std_ecu(
            "SONAR_L",
            "Ultrasonic Corner Sonar Sensor Left",
            "adas",
            hs,
            0x71D,
            0x72D,
            vin,
            vec![],
        ),
        std_ecu(
            "SONAR_R",
            "Ultrasonic Corner Sonar Sensor Right",
            "adas",
            hs,
            0x71E,
            0x72E,
            vin,
            vec![],
        ),
        std_ecu(
            "SONAR_C",
            "Parking Sonar / Clearance Controller",
            "adas",
            hs,
            0x75D,
            0x77D,
            vin,
            vec![],
        ),
        std_ecu(
            "IPDM",
            "Intelligent Power Distribution Module E/R",
            "electrical",
            hs,
            0x74D,
            0x76D,
            vin,
            vec![],
        ),
        std_ecu(
            "CGW",
            "Central CAN Gateway (OBD/CAR-CAN/EV-CAN)",
            "electrical",
            hs,
            0x74E,
            0x76E,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag SRS Diagnostic Sensor Unit",
            "safety",
            hs,
            0x752,
            0x772,
            vin,
            vec![],
        ),
        std_ecu(
            "E_PKB",
            "Electric Parking Brake Control Unit",
            "chassis",
            hs,
            0x755,
            0x775,
            vin,
            vec![],
        ),
        std_ecu(
            "HV_SEC",
            "Secondary BMS Black-Box / Freeze-Frame Channel",
            "hybrid",
            hs,
            0x796,
            0x7B6,
            vin,
            vec![],
        ),
        std_ecu(
            "E_SHIFT",
            "Shift-by-Wire Electric Shift Control Module",
            "powertrain",
            hs,
            0x79D,
            0x7BD,
            vin,
            vec![],
        ),
        std_ecu(
            "AVM",
            "Around View Monitor 360 Camera ECU",
            "adas",
            hs,
            0x7B7,
            0x7BA,
            vin,
            vec![],
        ),
    ];
    let mut veh = VehicleEmulator::new(
        Brand::Nissan,
        "Nissan Leaf ZE1 (40kWh e-Pedal / ProPILOT)",
        2019,
        vin,
        hs,
        ecus,
    );

    // Authentic passive CAR-CAN / EV-CAN broadcast frames (verified against CAR-can_AZE0.dbc & OVMS-3)
    veh.passive_frames = vec![
        // 0x385: Passive TPMS (FL=36.0, FR=36.25, RR=36.5, RL=36.25 psi, valid mask 0xFC)
        (
            CanId::standard(0x385).unwrap(),
            vec![0x00, 0x00, 144, 145, 146, 145, 0xFC, 0x00],
        ),
        // 0x421: Shifter position (0x08 = Park)
        (CanId::standard(0x421).unwrap(), vec![0x08]),
        // 0x1DB: LBC HV Bus Voltage (~380.0V = 760*0.5V) & Pack Current (0A)
        (
            CanId::standard(0x1DB).unwrap(),
            vec![0x00, 0x00, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        // 0x55B: LBC True SOC (~77.3%)
        (
            CanId::standard(0x55B).unwrap(),
            vec![0xC1, 0x40, 0xAA, 0x00, 0xE0, 0x00, 0x00, 0x00],
        ),
        // 0x5BC: LBC GIDS / SOH
        (
            CanId::standard(0x5BC).unwrap(),
            vec![0x78, 0x00, 0x00, 0x00, 0xB3, 0x00, 0x00, 0x00],
        ),
        // 0x5C0: LBC Battery Module Temperatures
        (
            CanId::standard(0x5C0).unwrap(),
            vec![0x40, 0x00, 0x4A, 0x00, 0x4C, 0x00, 0x00, 0x00],
        ),
    ];

    // Seed exact OVMS-3 (MIT) & real 2019 ZE1 capture KWP 0x21 LBC/HVAC telemetry blocks directly on ZE1 ECUs
    if let Some(lbc_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "LBC") {
        // 0x21 0x01: 51-byte ZE1 pack block (verified byte-for-byte against real 2019 ZE1 capture:
        //   [18..20] = Pack V (377.20V), [20..22] = 12V aux (12.90V), [28..30] = Hx (91.50%),
        //   [30..34] = u32 BE TrueSOC * 10000 (76.50%), [34..38] = u32 BE Capacity Ah * 10000 (104.20Ah))
        let mut p01 = alloc::vec![0u8; 51];
        p01[18] = 0x93;
        p01[19] = 0x58; // Pack voltage ~377.20 V
        p01[20] = 0x32;
        p01[21] = 0x64; // 12V aux ~12.900 V
        p01[28] = 0x23;
        p01[29] = 0xBE; // Hx = 91.50%
        let soc_u32: u32 = 765_000; // 76.5000%
        p01[30..34].copy_from_slice(&soc_u32.to_be_bytes());
        let ah_u32: u32 = 1_042_000; // 104.2000 Ah
        p01[34..38].copy_from_slice(&ah_u32.to_be_bytes());
        lbc_ecu.kwp_locals.insert(0x01, p01);

        // 0x21 0x02: 196-byte 96-cell voltage array (96 * u16 mV + pack_v/100 + bus_v/100)
        let mut p02 = alloc::vec![0u8; 196];
        let mut sum_mv: u32 = 0;
        for c in 0..96usize {
            let mv: u16 = 3922 + ((c * 7) % 15) as u16; // 3922..3936 mV (14 mV delta)
            sum_mv += mv as u32;
            p02[c * 2] = (mv >> 8) as u8;
            p02[c * 2 + 1] = (mv & 0xFF) as u8;
        }
        let pack_v_centi = (sum_mv / 10) as u16;
        p02[192] = (pack_v_centi >> 8) as u8;
        p02[193] = (pack_v_centi & 0xFF) as u8;
        p02[194] = (pack_v_centi >> 8) as u8;
        p02[195] = (pack_v_centi & 0xFF) as u8;
        lbc_ecu.kwp_locals.insert(0x02, p02);

        // 0x21 0x03: LBC cell voltage min/max stats (cross-validated: wican-fw leaf-ze1 + Car Scanner)
        let mut p03 = alloc::vec![0u8; 24];
        p03[15] = 0x0F;
        p03[16] = 0x0F;
        p03[17] = 0x60; // Vmax = 3936 mV (matches 21 02 array)
        p03[18] = 0x0F;
        p03[19] = 0x52; // Vmin = 3922 mV (matches 21 02 array)
        lbc_ecu.kwp_locals.insert(0x03, p03);

        // 0x21 0x04: 29-byte ZE1 pack temperatures (4 thermistors: 19C, 20C, unused, 19C)
        let mut p04 = alloc::vec![0xFFu8; 29];
        p04[0] = 0x02;
        p04[1] = 0x0D;
        p04[2] = 19;
        p04[3] = 0x02;
        p04[4] = 0x03;
        p04[5] = 20;
        p04[6] = 0xFF;
        p04[7] = 0xFF;
        p04[8] = 0xFF;
        p04[9] = 0x02;
        p04[10] = 0x0B;
        p04[11] = 19;
        p04[12] = 19;
        lbc_ecu.kwp_locals.insert(0x04, p04);

        // 0x21 0x06: 24-byte cell balancing shunt states (2 bits/cell * 96 cells, verified against 2019 ZE1 capture)
        lbc_ecu.kwp_locals.insert(0x06, alloc::vec![0u8; 24]);

        // 0x21 0x61: 329-byte ZE1 SOH + OCV table block (Hx=[0..2], SOH=[2..4] / 100.0 -> 89.45%)
        let mut p61 = alloc::vec![0u8; 329];
        p61[0..2].copy_from_slice(&9150u16.to_be_bytes());
        p61[2..4].copy_from_slice(&8945u16.to_be_bytes());
        lbc_ecu.kwp_locals.insert(0x61, p61);
        // 0x21 0x62: 118-byte lifetime charge & thermal/SOC histogram (real ZE1 layout)
        let mut p62 = alloc::vec![0u8; 118];
        p62[0..2].copy_from_slice(&892u16.to_be_bytes()); // L1/L2 AC charges
        p62[2..4].copy_from_slice(&42u16.to_be_bytes()); // Quick charges
        lbc_ecu.kwp_locals.insert(0x62, p62);
        // 0x21 0x65: 378-byte internal BMS anti-rollback odometer (off 16..20) + lifetime current histogram
        let mut p65 = alloc::vec![0u8; 378];
        p65[16..20].copy_from_slice(&64_600u32.to_be_bytes()); // Matches synthetic Meter 0x0E01 odometer
        lbc_ecu.kwp_locals.insert(0x65, p65);
        lbc_ecu.kwp_locals.insert(0x90, b"K7R20164".to_vec());
    }
    if let Some(hv_sec) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "HV_SEC") {
        // 0x796->0x7B6 secondary BMS black-box channel (96 cells in 21 02 + 1540B event slot 21 13)
        hv_sec
            .kwp_locals
            .insert(0x01, 14_250u16.to_be_bytes().to_vec());
        let mut s02 = alloc::vec![0u8; 196];
        for c in 0..96usize {
            let mv: u16 = 3920 + ((c * 7) % 15) as u16;
            s02[c * 2..c * 2 + 2].copy_from_slice(&mv.to_be_bytes());
        }
        hv_sec.kwp_locals.insert(0x02, s02);
    }
    if let Some(inv_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "INVERTER") {
        inv_ecu.kwp_locals.insert(0x01, alloc::vec![0u8; 12]);
        inv_ecu.kwp_locals.insert(0x03, alloc::vec![0u8; 12]);
        inv_ecu.kwp_locals.insert(0x04, alloc::vec![0u8; 12]);
    }
    if let Some(bcm_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "BCM") {
        // 0x21 0x01: 96-byte ZE1 BCM comfort customization & body-state bitmap (synthetic factory defaults)
        let mut b01 = alloc::vec![0u8; 96];
        b01[0] = 0x80; // pdu[2]: selective unlock On, room lamp unlock-link On, room lamp batt saver On
        b01[2] = 0x21; // pdu[4]: room lamp fade-on MODE2, fade-off MODE1, logic MODE1
        b01[4] = 0x1E; // pdu[6]: answer-horn On (bit 7 = 0)
        b01[5] = 0x48; // pdu[7]: security alarm On
        b01[6] = 0x93; // pdu[8]: horn chirp Off, multiple answer-back MODE2, retained power MODE1
        b01[8] = 0x14; // pdu[10]: custom auto-light MODE2, battery saver On, trunk open MODE2
        b01[13] = 0xBF; // pdu[15]: speed-dependent wiper On
        b01[16] = 0x7E; // pdu[18]: rear wiper on reverse On
        b01[34] = 0x82; // pdu[36]: auto unlock MODE2, auto-light logic MODE2
        b01[41] = 0x81; // pdu[43]: auto lock/unlock Off, auto-lock trigger Shift-out-of-P
        bcm_ecu.kwp_locals.insert(0x01, b01);
        bcm_ecu.kwp_locals.insert(
            0x10,
            vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        );
        bcm_ecu
            .kwp_locals
            .insert(0x1F, vec![0x00, 0x00, 0x00, 0x00]);
    }
    if let Some(vsp_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "VSP") {
        vsp_ecu
            .kwp_locals
            .insert(0x01, vec![0xFE, 0xF8, 0xF7, 0x38, 0x00, 0x00, 0x00, 0x00]);
        vsp_ecu
            .kwp_locals
            .insert(0x02, vec![0x00, 0x00, 0x10, 0x00, 0x00]);
        vsp_ecu
            .kwp_locals
            .insert(0x03, vec![0x10, 0x10, 0x10, 0x00, 0x00]);
        vsp_ecu
            .kwp_locals
            .insert(0x04, vec![0x10, 0x00, 0x00, 0x00, 0x00]);
        vsp_ecu.kwp_locals.insert(
            0x05,
            vec![
                0x48, 0x00, 0x80, 0xE0, 0x1A, 0x87, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
            ],
        );
    }
    if let Some(tcu_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "TCU") {
        tcu_ecu.kwp_locals.insert(
            0x10,
            vec![
                0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x55, 0x00, 0xC5, 0xC5, 0xC5, 0xC5,
            ],
        );
    }
    if let Some(av_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "MULTI_AV") {
        av_ecu.kwp_locals.insert(0x00, vec![0xA0, 0x00, 0x7F, 0xFE]);
    }
    if let Some(vsp_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "VSP") {
        // Real 2019 ZE1 VSP (0x73F->0x761) KWP 0x21 0x05 active sound profile block
        vsp_ecu.kwp_locals.insert(
            0x05,
            vec![
                0x40, 0x00, 0x80, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
            ],
        );
    }
    if let Some(avm_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "AVM") {
        // Real 2019 ZE1 AVM (0x7B7->0x7BA) KWP 0x21 0x1A: Moving Object Detection (0x01=On, 0x00=Off)
        avm_ecu.kwp_locals.insert(0x1A, vec![0x01]);
    }
    if let Some(tcu_nav) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "TCU_NAV") {
        tcu_nav.kwp_locals.insert(0x04, vec![0x01]);
    }
    // Seed Nissan ECU part/SW version IDs queried by LeafSpy Pro (0x21 0x83, 0x21 0x84, 0x22 0xF1A1) on all ZE1 ECUs
    for ecu in &mut veh.ecus {
        ecu.kwp_locals
            .insert(0x83, b"5SA2A0000000000000000000".to_vec());
        ecu.kwp_locals.insert(0x84, b"5SA2A-ZE1-SW01".to_vec());
        ecu.dids.insert(0xF1A1, b"476005SA2A".to_vec());
    }
    if let Some(chg_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "CHARGER") {
        let mut vin_kwp = vin.as_bytes().to_vec();
        vin_kwp.extend_from_slice(&[0x00, 0x00]);
        chg_ecu.kwp_locals.insert(0x81, vin_kwp); // OVMS-3 MIT: 0x797 21 81 -> 17B VIN + 00 00
    }
    if let Some(hvac_ecu) = veh.ecus.iter_mut().find(|e| e.cfg.short_name == "HVAC") {
        // Ambient 18C (58-40), Cabin 21C (61-40), Evaporator 7C (47-40)
        hvac_ecu.kwp_locals.insert(0x10, vec![58, 61, 47]);
    }
    veh
}

/// Honda / Acura — uses 29-bit extended ISO 15765-4 CAN addressing.
fn build_honda_ext29() -> VehicleEmulator {
    let vin = "JHMCR2F80GC000001";
    let ext = LinkConfig::EXT_CAN_500K;
    let mut ecm = ext_ecu(
        "ECM",
        "Honda PGM-FI Engine ECU",
        "powertrain",
        ext,
        0x18DA_10F1,
        0x18DA_F110,
        vin,
        vec![],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(710, 89, 0, 14200);
    let ecus = vec![
        ecm,
        ext_ecu(
            "TCM",
            "Transmission Control Module",
            "powertrain",
            ext,
            0x18DA_18F1,
            0x18DA_F118,
            vin,
            vec![],
        ),
        ext_ecu(
            "VSA",
            "Vehicle Stability Assist / ABS",
            "chassis",
            ext,
            0x18DA_28F1,
            0x18DA_F128,
            vin,
            vec![],
        ),
        ext_ecu(
            "SRS",
            "Supplemental Restraint System",
            "safety",
            ext,
            0x18DA_58F1,
            0x18DA_F158,
            vin,
            vec![],
        ),
        ext_ecu(
            "MICU",
            "Multiplex Integrated Control Unit",
            "body",
            ext,
            0x18DA_40F1,
            0x18DA_F140,
            vin,
            vec![],
        ),
        // Real-car Honda 29-bit EPS, SRS & EBB ECUs verified against commaai/opendbc (MIT)
        ext_ecu(
            "EPS",
            "Electric Power Steering (29-bit)",
            "chassis",
            ext,
            0x18DA_30F1,
            0x18DA_F130,
            vin,
            vec![],
        ),
        ext_ecu(
            "SRS_B",
            "Supplemental Restraint Secondary",
            "safety",
            ext,
            0x18DA_53F1,
            0x18DA_F153,
            vin,
            vec![],
        ),
        ext_ecu(
            "EBB",
            "Electric Brake Booster",
            "chassis",
            ext,
            0x18DA_2BF1,
            0x18DA_F12B,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(
        Brand::Honda,
        "Honda Accord / Civic (29-bit CAN)",
        2017,
        vin,
        ext,
        ecus,
    )
}

fn build_vag() -> VehicleEmulator {
    let vin = "WVWZZZAUZHW000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "01-ECM",
        "J623 Engine Electronics",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(780, 90, 0, 14200);
    let ecus = vec![
        ecm,
        std_ecu(
            "02-TCM",
            "J743 DSG Transmission",
            "powertrain",
            hs,
            0x7E1,
            0x7E9,
            vin,
            vec![],
        ),
        std_ecu(
            "03-ABS",
            "J104 ABS Brakes / ESC",
            "chassis",
            hs,
            0x713,
            0x77D,
            vin,
            vec![],
        ),
        std_ecu(
            "09-BCM",
            "J519 Central Electrics",
            "body",
            hs,
            0x70E,
            0x778,
            vin,
            vec![],
        ),
        std_ecu(
            "15-SRS",
            "J234 Airbag Control Module",
            "safety",
            hs,
            0x715,
            0x77F,
            vin,
            vec![],
        ),
        std_ecu(
            "17-IPC",
            "J285 Instrument Cluster",
            "body",
            hs,
            0x714,
            0x77E,
            vin,
            vec![],
        ),
        std_ecu(
            "19-GW",
            "J533 CAN Gateway",
            "gateway",
            hs,
            0x710,
            0x77A,
            vin,
            vec![],
        ),
        // Real-car MQB EPS & ACC Radar verified against commaai/opendbc (MIT)
        std_ecu(
            "44-EPS",
            "J500 Steering Assistance",
            "chassis",
            hs,
            0x712,
            0x77C,
            vin,
            vec![],
        ),
        std_ecu(
            "13-ACC",
            "J428 Adaptive Cruise Radar",
            "adas",
            hs,
            0x757,
            0x7C1,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Vag, "VW Golf VII / MQB", 2017, vin, hs, ecus)
}

fn build_bmw() -> VehicleEmulator {
    let vin = "WBA3A5C50DF000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut dme = std_ecu(
        "DME",
        "Digital Motor Electronics",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    dme.responds_to_obd_functional = true;
    dme.mode01_pids = default_engine_pids(680, 95, 0, 14400);
    let mut dsc = std_ecu(
        "DSC",
        "Dynamic Stability Control / ZGW Gateway",
        "chassis",
        hs,
        0x6F1,
        0x629,
        vin,
        vec![],
    );
    dsc.uds_dids.insert(0x1010, vin.as_bytes().to_vec());
    let ecus = vec![
        dme,
        std_ecu(
            "EGS",
            "Electronic Transmission Control",
            "powertrain",
            hs,
            0x7E1,
            0x7E9,
            vin,
            vec![],
        ),
        dsc,
        std_ecu(
            "FEM",
            "Front Electronic Module",
            "body",
            hs,
            0x6F2,
            0x640,
            vin,
            vec![],
        ),
        std_ecu(
            "KOMBI",
            "Instrument Cluster",
            "body",
            hs,
            0x6F3,
            0x660,
            vin,
            vec![],
        ),
        std_ecu(
            "ACSM",
            "Advanced Crash Safety Module",
            "safety",
            hs,
            0x6F4,
            0x601,
            vin,
            vec![],
        ),
    ];
    let mut veh = VehicleEmulator::new(Brand::Bmw, "BMW F30 328i", 2014, vin, hs, ecus);
    // Authentic BMW F/G-series ZGW/FEM Gateway Extended ISO-TP ECUs (`0x6F1:<ext>` -> `0x6<ext>:F1`)
    for &(short, long, subsys, ext, rx_id) in &[
        (
            "GW_DME",
            "BMW Gateway DME (0x6F1:12)",
            "powertrain",
            0x12u8,
            0x612u16,
        ),
        (
            "GW_EGS",
            "BMW Gateway EGS (0x6F1:18)",
            "powertrain",
            0x18u8,
            0x618u16,
        ),
        (
            "GW_DSC",
            "BMW Gateway DSC (0x6F1:29)",
            "chassis",
            0x29u8,
            0x629u16,
        ),
        (
            "GW_FEM",
            "BMW Gateway FEM/BDC (0x6F1:40)",
            "body",
            0x40u8,
            0x640u16,
        ),
        (
            "GW_KOMBI",
            "BMW Gateway KOMBI (0x6F1:60)",
            "body",
            0x60u8,
            0x660u16,
        ),
        (
            "GW_IHKA",
            "BMW Gateway IHKA (0x6F1:78)",
            "hvac",
            0x78u8,
            0x678u16,
        ),
    ] {
        let mut node = crate::ecu::EcuNode::from_config(std_ecu(
            short,
            long,
            subsys,
            hs,
            0x6F1,
            rx_id,
            vin,
            vec![],
        ));
        node.ext_addr = Some(ext);
        node.resp_ext_addr = Some(0xF1);
        veh.ecus.push(node);
    }
    veh
}

fn build_mercedes(brand: Brand, model: &str, vin: &str) -> VehicleEmulator {
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut me = std_ecu(
        "ME",
        "Motor Electronics (ME9.7/MED17)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    me.responds_to_obd_functional = true;
    me.mode01_pids = default_engine_pids(670, 91, 0, 14250);
    let ecus = vec![
        me,
        std_ecu(
            "VGS",
            "7G-Tronic Transmission",
            "powertrain",
            hs,
            0x7E1,
            0x7E9,
            vin,
            vec![],
        ),
        // Authentic Mercedes-Benz Central Gateway (CGW): TX 0x602 -> RX 0x480
        std_ecu(
            "CGW",
            "Central Gateway Control Unit (ZGW/CGW)",
            "gateway",
            hs,
            0x602,
            0x480,
            vin,
            vec![],
        ),
        std_ecu(
            "ESP",
            "Electronic Stability Program",
            "chassis",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "EZS",
            "Electronic Ignition Switch",
            "security",
            hs,
            0x721,
            0x729,
            vin,
            vec![],
        ),
        std_ecu(
            "SAM_F",
            "Front Signal Acquisition Module",
            "body",
            hs,
            0x722,
            0x72A,
            vin,
            vec![],
        ),
        std_ecu(
            "KI",
            "Instrument Cluster",
            "body",
            hs,
            0x723,
            0x72B,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(brand, model, 2015, vin, hs, ecus)
}

fn build_ford() -> VehicleEmulator {
    let vin = "1FA6P8CF0H5000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let ms = LinkConfig::MS_CAN_125K;
    let mut pcm = std_ecu(
        "PCM",
        "Powertrain Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    pcm.responds_to_obd_functional = true;
    pcm.mode01_pids = default_engine_pids(700, 90, 0, 14200);
    let ecus = vec![
        pcm,
        std_ecu(
            "ABS",
            "Anti-Lock Brake System",
            "chassis",
            hs,
            0x760,
            0x768,
            vin,
            vec![],
        ),
        std_ecu(
            "BCM",
            "Body Control Module",
            "body",
            hs,
            0x726,
            0x72E,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "APIM",
            "Accessory Protocol Interface Module (SYNC)",
            "infotainment",
            ms,
            0x7D0,
            0x7D8,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Climate Control Module",
            "hvac",
            ms,
            0x733,
            0x73B,
            vin,
            vec![],
        ),
        // Real-car Ford EPS, IPMA & CCM verified against commaai/opendbc (MIT)
        std_ecu(
            "EPS",
            "Power Steering Control Module (PSCM)",
            "chassis",
            hs,
            0x730,
            0x738,
            vin,
            vec![],
        ),
        std_ecu(
            "IPMA",
            "Image Processing Module A (Forward Camera)",
            "adas",
            hs,
            0x706,
            0x70E,
            vin,
            vec![],
        ),
        std_ecu(
            "CCM",
            "Cruise Control Module (Forward Radar)",
            "adas",
            hs,
            0x764,
            0x76C,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(
        Brand::Ford,
        "Ford F-150 / Mustang (HS+MS CAN)",
        2017,
        vin,
        hs,
        ecus,
    )
}

fn build_volvo() -> VehicleEmulator {
    let vin = "YV1BZ8256D1000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let ms = LinkConfig::MS_CAN_125K;
    let mut ecm = std_ecu(
        "ECM",
        "Engine Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(720, 89, 0, 14150);
    let mut cem = std_ecu(
        "CEM",
        "Central Electronic Module",
        "body",
        hs,
        0x726,
        0x72E,
        vin,
        vec![],
    );
    // Volvo P3 CEM DID 0xF1A2 (HW/config ID), 0xF114 (11-byte header + VIN), 0xDD01 (odometer km)
    cem.uds_dids.insert(0xF1A2, b"VCC-CEM-P3-31327215".to_vec());
    let mut f114 = vec![
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
    ];
    f114.extend_from_slice(vin.as_bytes());
    cem.uds_dids.insert(0xF114, f114);
    cem.uds_dids.insert(0xDD01, vec![0x01, 0xD4, 0xC0]); // 120,000 km
    let ecus = vec![
        ecm,
        std_ecu(
            "TCM",
            "Transmission Control Module",
            "powertrain",
            hs,
            0x7E1,
            0x7E9,
            vin,
            vec![],
        ),
        cem,
        std_ecu(
            "BCM",
            "Brake Control Module",
            "chassis",
            hs,
            0x760,
            0x768,
            vin,
            vec![],
        ),
        std_ecu(
            "DEM",
            "Differential Electronic Module (Haldex)",
            "drivetrain",
            hs,
            0x793,
            0x79B,
            vin,
            vec![],
        ),
        std_ecu(
            "DIM",
            "Driver Information Module",
            "body",
            ms,
            0x720,
            0x728,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Volvo, "Volvo XC70 / P3", 2013, vin, hs, ecus)
}

fn build_psa() -> VehicleEmulator {
    let vin = "VF3M45GYZKS000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "PSA Engine Control Module (MED17/DCM6.2)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(750, 89, 0, 14200);
    let mut tcm = std_ecu(
        "TCM",
        "EAT6/EAT8 Transmission Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (750u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        // Authentic PSA Built-in Systems Interface (BSI): TX 0x752 -> RX 0x652
        std_ecu(
            "BSI",
            "Built-in Systems Interface (BSI2010)",
            "body",
            hs,
            0x752,
            0x652,
            vin,
            vec![],
        ),
        std_ecu(
            "ABS",
            "ABS / ESP Control Module",
            "chassis",
            hs,
            0x760,
            0x660,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag Control Module",
            "safety",
            hs,
            0x737,
            0x717,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Climate Control Module",
            "hvac",
            hs,
            0x733,
            0x73B,
            vin,
            vec![],
        ),
        // Real-car PSA Forward Radar verified against commaai/opendbc (MIT)
        std_ecu(
            "ADAS",
            "Forward Radar / Emergency Braking",
            "adas",
            hs,
            0x6B6,
            0x696,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Psa, "Peugeot 3008 II", 2019, vin, hs, ecus)
}

fn build_fiat() -> VehicleEmulator {
    let vin = "ZFA3340000P000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Fiat / FCA Engine Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(790, 90, 0, 14050);
    let mut tcm = std_ecu(
        "TCM",
        "Transmission Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (790u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        // Authentic Fiat/FCA Body Computer Module (BCM): TX 0x620 -> RX 0x504
        std_ecu(
            "BCM",
            "Body Computer Module (NBC)",
            "body",
            hs,
            0x620,
            0x504,
            vin,
            vec![],
        ),
        std_ecu(
            "ABS",
            "ABS / ESC Braking Module",
            "chassis",
            hs,
            0x760,
            0x660,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Occupant Restraint Controller",
            "safety",
            hs,
            0x737,
            0x73F,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Climate Control Module",
            "hvac",
            hs,
            0x733,
            0x713,
            vin,
            vec![],
        ),
        // Real-car PSA Forward Radar verified against commaai/opendbc (MIT)
        std_ecu(
            "ADAS",
            "Forward Radar / Emergency Braking",
            "adas",
            hs,
            0x6B6,
            0x696,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Fiat, "Fiat 500X / Alfa Giulia", 2018, vin, hs, ecus)
}

fn build_gm() -> VehicleEmulator {
    let vin = "1GNSKCKC0GR000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "GM Engine Control Module (E92)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(680, 91, 0, 14100);
    let mut tcm = std_ecu(
        "TCM",
        "GM 6L80 Transmission Control Module",
        "powertrain",
        hs,
        0x7E2,
        0x7EA,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (680u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        // Authentic GM Body Control Module (BCM): TX 0x688 -> RX 0x6A8
        std_ecu(
            "BCM",
            "GM Body Control Module",
            "body",
            hs,
            0x688,
            0x6A8,
            vin,
            vec![make_dtc("U0140", 0x00, 0x09)],
        ),
        std_ecu(
            "EBCM",
            "Electronic Brake Control Module (ABS)",
            "chassis",
            hs,
            0x760,
            0x768,
            vin,
            vec![make_dtc("C0035", 0x00, 0x09)],
        ),
        std_ecu(
            "SDM",
            "Sensing and Diagnostic Module (Airbag)",
            "safety",
            hs,
            0x737,
            0x73F,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "HVAC Control Module",
            "hvac",
            hs,
            0x733,
            0x73B,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Gm, "Chevrolet Tahoe 5.3", 2016, vin, hs, ecus)
}

fn build_opel() -> VehicleEmulator {
    let vin = "W0VZT6EG5J1000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Opel / Vauxhall Engine Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(780, 90, 0, 14100);
    let mut tcm = std_ecu(
        "TCM",
        "Transmission Control Module",
        "powertrain",
        hs,
        0x7E2,
        0x7EA,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (780u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        std_ecu(
            "BCM",
            "Opel/GM Body Control Module",
            "body",
            hs,
            0x688,
            0x511,
            vin,
            vec![],
        ),
        std_ecu(
            "BSI",
            "PSA-Platform Built-in Systems Interface",
            "body",
            hs,
            0x752,
            0x652,
            vin,
            vec![],
        ),
        std_ecu(
            "ABS",
            "Electronic Stability Program",
            "chassis",
            hs,
            0x760,
            0x660,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag Control Module",
            "safety",
            hs,
            0x737,
            0x717,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Opel, "Opel Insignia B", 2018, vin, hs, ecus)
}

fn build_renault() -> VehicleEmulator {
    let vin = "VF1RFB00159000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Renault Engine Injection ECU",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(760, 88, 0, 14150);
    let mut tcm = std_ecu(
        "TCM",
        "EDC Dual-Clutch Transmission ECU",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (760u16 * 4).to_be_bytes().to_vec());
    // Authentic Renault/Nissan CMF alliance CAN topology (rx = tx + 0x20)
    let ecus = vec![
        ecm,
        tcm,
        std_ecu(
            "ABS",
            "ABS / ESC Braking ECU",
            "chassis",
            hs,
            0x740,
            0x760,
            vin,
            vec![make_dtc("C0040", 0x00, 0x09)],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x743,
            0x763,
            vin,
            vec![],
        ),
        std_ecu(
            "UCH",
            "Body Control Module (UCH)",
            "body",
            hs,
            0x745,
            0x765,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag / Pretensioners ECU",
            "safety",
            hs,
            0x752,
            0x772,
            vin,
            vec![],
        ),
        std_ecu(
            "UPCH",
            "Underhood Protection & Switching Unit",
            "electrical",
            hs,
            0x74D,
            0x76D,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Renault, "Renault Megane IV", 2018, vin, hs, ecus)
}

fn build_porsche() -> VehicleEmulator {
    let vin = "WP1AA2A21FLA00001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut dme = std_ecu(
        "DME",
        "Porsche Digital Motor Electronics",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    dme.responds_to_obd_functional = true;
    dme.mode01_pids = default_engine_pids(650, 92, 0, 14300);
    let mut pdk = std_ecu(
        "PDK",
        "Tiptronic / PDK Transmission Control",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    pdk.responds_to_obd_functional = true;
    pdk.mode01_pids
        .insert(0x0C, (650u16 * 4).to_be_bytes().to_vec());
    // Authentic Porsche MLB/VW-group CAN topology (rx = tx + 0x6A)
    let ecus = vec![
        dme,
        pdk,
        std_ecu(
            "GW",
            "CAN Gateway Control Module",
            "gateway",
            hs,
            0x710,
            0x77A,
            vin,
            vec![],
        ),
        std_ecu(
            "PSM",
            "Porsche Stability Management (ABS)",
            "chassis",
            hs,
            0x713,
            0x77D,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Cluster",
            "body",
            hs,
            0x714,
            0x77E,
            vin,
            vec![],
        ),
        std_ecu(
            "POSIP",
            "Airbag / Restraint Control Unit",
            "safety",
            hs,
            0x715,
            0x77F,
            vin,
            vec![],
        ),
        std_ecu(
            "BCM",
            "Front-End Electronics (BCM)",
            "body",
            hs,
            0x70E,
            0x778,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Porsche, "Porsche Cayenne 958", 2015, vin, hs, ecus)
}

fn build_hyundai() -> VehicleEmulator {
    let vin = "KM8J33AL6KU000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Hyundai / Kia Engine Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(720, 88, 0, 14200);
    let mut tcm = std_ecu(
        "TCM",
        "Transmission Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (720u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        std_ecu(
            "ABS",
            "ABS / ESC Electronic Stability Control",
            "chassis",
            hs,
            0x7D1,
            0x7D9,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag Control Unit (ACU)",
            "safety",
            hs,
            0x7D2,
            0x7DA,
            vin,
            vec![],
        ),
        std_ecu(
            "BCM",
            "Body Control Module / IBU",
            "body",
            hs,
            0x7A0,
            0x7A8,
            vin,
            vec![],
        ),
        std_ecu(
            "CLU",
            "Instrument Cluster Module",
            "body",
            hs,
            0x7C6,
            0x7CE,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Full Automatic Temperature Control",
            "hvac",
            hs,
            0x7B3,
            0x7BB,
            vin,
            vec![],
        ),
        // Real-car Hyundai/Kia MDPS, MFC & SCC verified against commaai/opendbc (MIT)
        std_ecu(
            "MDPS",
            "Motor Driven Power Steering (EPS)",
            "chassis",
            hs,
            0x7D4,
            0x7DC,
            vin,
            vec![],
        ),
        std_ecu(
            "MFC",
            "Multi-Function Forward Camera",
            "adas",
            hs,
            0x7C4,
            0x7CC,
            vin,
            vec![],
        ),
        std_ecu(
            "SCC",
            "Smart Cruise Control Radar",
            "adas",
            hs,
            0x7D0,
            0x7D8,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(
        Brand::Hyundai,
        "Hyundai Ioniq / Tucson",
        2019,
        vin,
        hs,
        ecus,
    )
}

fn build_subaru() -> VehicleEmulator {
    let vin = "4S4BSANC0H3000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Subaru Engine Control Module (FB25)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(690, 90, 0, 14100);
    let mut tcm = std_ecu(
        "TCM",
        "Lineartronic CVT Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (690u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        ecm,
        tcm,
        std_ecu(
            "VDC",
            "Vehicle Dynamics Control (ABS)",
            "chassis",
            hs,
            0x7B0,
            0x7B8,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag Control Module",
            "safety",
            hs,
            0x780,
            0x788,
            vin,
            vec![],
        ),
        std_ecu(
            "BIU",
            "Body Integrated Unit",
            "body",
            hs,
            0x752,
            0x75A,
            vin,
            vec![],
        ),
        std_ecu(
            "EYESIGHT",
            "EyeSight Stereo Camera ADAS",
            "adas",
            hs,
            0x7A7,
            0x7AF,
            vin,
            vec![],
        ),
        std_ecu(
            "EPS",
            "Electric Power Steering Module",
            "chassis",
            hs,
            0x746,
            0x74E,
            vin,
            vec![],
        ),
        // Real-car Subaru EyeSight Gen3+ camera verified against commaai/opendbc (MIT)
        std_ecu(
            "ES_CAM",
            "EyeSight Forward Camera (0x787)",
            "adas",
            hs,
            0x787,
            0x78F,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(Brand::Subaru, "Subaru Outback 2.5i", 2017, vin, hs, ecus)
}

fn build_chrysler() -> VehicleEmulator {
    let vin = "1C4RJFBG0GC000001";
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut pcm = std_ecu(
        "PCM",
        "Powertrain Control Module (Pentastar 3.6)",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)],
    );
    pcm.responds_to_obd_functional = true;
    pcm.mode01_pids = default_engine_pids(660, 93, 0, 14200);
    let mut tcm = std_ecu(
        "TCM",
        "ZF 8HP45 Transmission Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (660u16 * 4).to_be_bytes().to_vec());
    let ecus = vec![
        pcm,
        tcm,
        // FCA/Chrysler Body Control Module shares 0x620 -> 0x504 CAN addressing
        std_ecu(
            "BCM",
            "Body Control Module (TIPM/BCM)",
            "body",
            hs,
            0x620,
            0x504,
            vin,
            vec![],
        ),
        std_ecu(
            "ABS",
            "Anti-Lock Brake Module",
            "chassis",
            hs,
            0x760,
            0x768,
            vin,
            vec![],
        ),
        std_ecu(
            "ORC",
            "Occupant Restraint Controller",
            "safety",
            hs,
            0x737,
            0x73F,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Panel Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "RFH",
            "Radio Frequency Hub (Keyless)",
            "security",
            hs,
            0x742,
            0x74A,
            vin,
            vec![],
        ),
        // Real-car FCA/Chrysler EPS, ACC Radar & SRS verified against commaai/opendbc (MIT)
        std_ecu(
            "EPS",
            "Electric Power Steering Module",
            "chassis",
            hs,
            0x75A,
            0x76A,
            vin,
            vec![],
        ),
        std_ecu(
            "ACC",
            "Adaptive Cruise Control Radar",
            "adas",
            hs,
            0x753,
            0x75B,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS_B",
            "Occupant Restraint Secondary (0x744)",
            "safety",
            hs,
            0x744,
            0x74C,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(
        Brand::Chrysler,
        "Jeep Grand Cherokee WK2",
        2016,
        vin,
        hs,
        ecus,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_standard_multi_ecu(
    brand: Brand,
    model: &str,
    year: u16,
    vin: &str,
    rpm: u16,
    coolant_c: i16,
    battery_mv: u16,
) -> VehicleEmulator {
    let hs = LinkConfig::STANDARD_HS_CAN_500K;
    let mut ecm = std_ecu(
        "ECM",
        "Engine Control Module",
        "powertrain",
        hs,
        0x7E0,
        0x7E8,
        vin,
        vec![make_dtc("P0171", 0x00, 0x0C)], // Confirmed + Pending Lean Bank 1
    );
    ecm.responds_to_obd_functional = true;
    ecm.mode01_pids = default_engine_pids(rpm, coolant_c, 0, battery_mv);

    let mut tcm = std_ecu(
        "TCM",
        "Transmission Control Module",
        "powertrain",
        hs,
        0x7E1,
        0x7E9,
        vin,
        vec![],
    );
    tcm.responds_to_obd_functional = true;
    tcm.mode01_pids
        .insert(0x0C, (rpm * 4).to_be_bytes().to_vec());

    let ecus = vec![
        ecm,
        tcm,
        std_ecu(
            "ABS",
            "Anti-lock Braking System",
            "chassis",
            hs,
            0x760,
            0x768,
            vin,
            vec![],
        ),
        std_ecu(
            "SRS",
            "Airbag / Restraint Control Module",
            "safety",
            hs,
            0x737,
            0x73F,
            vin,
            vec![],
        ),
        std_ecu(
            "BCM",
            "Body Control Module",
            "body",
            hs,
            0x726,
            0x72E,
            vin,
            vec![],
        ),
        std_ecu(
            "IPC",
            "Instrument Cluster",
            "body",
            hs,
            0x720,
            0x728,
            vin,
            vec![],
        ),
        std_ecu(
            "HVAC",
            "Climate Control Module",
            "hvac",
            hs,
            0x733,
            0x73B,
            vin,
            vec![],
        ),
    ];
    VehicleEmulator::new(brand, model, year, vin, hs, ecus)
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_proto::CanId;

    #[test]
    fn all_28_brands_respond_to_obd_vin_and_rpm() {
        for &brand in Brand::ALL {
            let mut emu = build_brand_vehicle(brand);
            let func_id = if emu.default_link.protocol == canopy_proto::LinkProtocol::Iso15765Can29
            {
                CanId::OBD_FUNCTIONAL_29
            } else {
                CanId::OBD_FUNCTIONAL_11
            };

            let rpm_resps = emu.exchange_pdu(func_id, &[0x01, 0x0C]);
            assert!(!rpm_resps.is_empty(), "brand {:?} returned no RPM", brand);
            assert_eq!(rpm_resps[0].payload[0], 0x41);
            assert_eq!(rpm_resps[0].payload[1], 0x0C);

            let vin_resps = emu.exchange_pdu(func_id, &[0x09, 0x02]);
            assert!(!vin_resps.is_empty(), "brand {:?} returned no VIN", brand);
            assert_eq!(&vin_resps[0].payload[3..], emu.vin.as_bytes());
        }
    }

    #[test]
    fn jlr_lr4_has_all_32_ecus_and_real_dtcs() {
        let mut lr4 = build_brand_vehicle(Brand::Jlr);
        assert_eq!(lr4.ecus.len(), 37);
        // Query BCM (0x726) UDS 0x19 0x02 0xFF -> 4 DTCs
        let res = lr4.exchange_pdu(CanId::Standard(0x726), &[0x19, 0x02, 0xFF]);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].response_id, CanId::Standard(0x72E));
        // Header [0x59, 0x02, 0xFF] + 4 * 4 bytes = 19 bytes
        assert_eq!(res[0].payload.len(), 3 + 4 * 4);
        // Query BCM (0x726) master 448-byte CCF via UDS 22 E3 0E
        let ccf = lr4.exchange_pdu(CanId::Standard(0x726), &[0x22, 0xE3, 0x0E]);
        assert_eq!(ccf.len(), 1);
        assert_eq!(ccf[0].payload.len(), 3 + 448);
    }

    #[test]
    fn oem_verified_kwp_and_brand_ecus() {
        // GM KWP-on-CAN 1-byte TesterPresent (0x3E -> 0x7E) & ReadEcuId VIN (0x1A 0x90)
        let mut gm = build_brand_vehicle(Brand::Gm);
        let tp = gm.exchange_pdu(CanId::Standard(0x7E0), &[0x3E]);
        assert_eq!(tp[0].payload, vec![0x7E]);
        let kwp_vin = gm.exchange_pdu(CanId::Standard(0x7E0), &[0x1A, 0x90]);
        assert_eq!(&kwp_vin[0].payload[..2], &[0x5A, 0x90]);
        assert_eq!(&kwp_vin[0].payload[2..], gm.vin.as_bytes());

        // Nissan KWP-on-CAN session 0xC0 + ReadDataByLocalId 0x21 0x81
        let mut nissan = build_brand_vehicle(Brand::Nissan);
        assert_eq!(
            nissan.exchange_pdu(CanId::Standard(0x7E0), &[0x10, 0xC0])[0].payload,
            vec![0x50, 0xC0]
        );
        let n_vin = nissan.exchange_pdu(CanId::Standard(0x7E0), &[0x21, 0x81]);
        assert_eq!(&n_vin[0].payload[2..], nissan.vin.as_bytes());

        // PSA BSI 0x752 -> 0x652, Fiat BCM 0x620 -> 0x504, Volvo CEM 0x726 DID 0xF114
        let mut psa = build_brand_vehicle(Brand::Psa);
        let bsi = psa.exchange_pdu(CanId::Standard(0x752), &[0x22, 0xF1, 0x90]);
        assert_eq!(bsi[0].response_id, CanId::Standard(0x652));
        assert_eq!(&bsi[0].payload[3..], psa.vin.as_bytes());

        let mut fiat = build_brand_vehicle(Brand::Fiat);
        let bcm = fiat.exchange_pdu(CanId::Standard(0x620), &[0x22, 0xF1, 0x90]);
        assert_eq!(bcm[0].response_id, CanId::Standard(0x504));
        assert_eq!(&bcm[0].payload[3..], fiat.vin.as_bytes());

        let mut volvo = build_brand_vehicle(Brand::Volvo);
        let cem = volvo.exchange_pdu(CanId::Standard(0x726), &[0x22, 0xF1, 0x14]);
        assert_eq!(&cem[0].payload[14..31], volvo.vin.as_bytes());
        // OBD-over-UDS live DIDs + KWP 0x18 ReadDTCByStatus + Benz CGW + Toyota GW + PSA KWP 21 B0
        let rpm_did = volvo.exchange_pdu(CanId::Standard(0x7E0), &[0x22, 0xF4, 0x0C]);
        assert_eq!(&rpm_did[0].payload[..3], &[0x62, 0xF4, 0x0C]);
        let kwp_dtc = gm.exchange_pdu(CanId::Standard(0x7E0), &[0x18, 0x00, 0xFF, 0x00]);
        assert_eq!(&kwp_dtc[0].payload[..2], &[0x58, 0x01]);
        let psa_kwp = psa.exchange_pdu(CanId::Standard(0x752), &[0x21, 0xB0]);
        assert_eq!(&psa_kwp[0].payload[2..], psa.vin.as_bytes());
        let mut benz = build_brand_vehicle(Brand::MercedesBenz);
        let cgw = benz.exchange_pdu(CanId::Standard(0x602), &[0x22, 0xF1, 0x90]);
        assert_eq!(cgw[0].response_id, CanId::Standard(0x480));
        assert_eq!(&cgw[0].payload[3..], benz.vin.as_bytes());
        let mut toyota = build_brand_vehicle(Brand::Toyota);
        let tgw = toyota.exchange_pdu(CanId::Standard(0x700), &[0x09, 0x02]);
        assert_eq!(tgw[0].response_id, CanId::Standard(0x708));
        assert_eq!(&tgw[0].payload[3..], toyota.vin.as_bytes());
    }

    #[test]
    fn full_uds_flash_ddid_memory_ccf_dtc_setting_and_physics() {
        let mut lr4 = build_brand_vehicle(Brand::Jlr);
        let ecm = CanId::Standard(0x7E0);

        // 1. 256-byte multi-frame CCF (`0xDE02`) read + NRC 0x33 lock + unlock + write + readback
        let ccf0 = lr4.exchange_pdu(ecm, &[0x22, 0xDE, 0x02]);
        assert_eq!(ccf0[0].payload.len(), 3 + 256);
        let mut new_ccf = ccf0[0].payload[3..].to_vec();
        new_ccf[0] ^= 0xFF;
        new_ccf[255] ^= 0x55;
        let mut wr_ccf = vec![0x2E, 0xDE, 0x02];
        wr_ccf.extend_from_slice(&new_ccf);
        assert_eq!(
            lr4.exchange_pdu(ecm, &wr_ccf)[0].payload,
            vec![0x7F, 0x2E, 0x33]
        );
        assert_eq!(lr4.exchange_pdu(ecm, &[0x10, 0x03])[0].payload[0], 0x50);
        assert_eq!(lr4.exchange_pdu(ecm, &[0x27, 0x01])[0].payload[0], 0x67);
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x27, 0x02, 1, 2, 3, 4])[0].payload[0],
            0x67
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &wr_ccf)[0].payload,
            vec![0x6E, 0xDE, 0x02]
        );
        assert_eq!(
            &lr4.exchange_pdu(ecm, &[0x22, 0xDE, 0x02])[0].payload[3..],
            new_ccf.as_slice()
        );

        // 2. Dynamic DID (`0x2C`) + Read (`0x22`) + Periodic (`0x2A`)
        assert_eq!(
            lr4.exchange_pdu(
                ecm,
                &[
                    0x2C, 0x01, 0xF2, 0x10, 0xF4, 0x0C, 0x01, 0x02, 0xF4, 0x05, 0x01, 0x01
                ]
            )[0]
            .payload,
            vec![0x6C, 0x01, 0xF2, 0x10]
        );
        let ddid = lr4.exchange_pdu(ecm, &[0x22, 0xF2, 0x10]);
        assert_eq!(ddid[0].payload.len(), 3 + 3); // 2B RPM + 1B ECT
        let per = lr4.exchange_pdu(ecm, &[0x2A, 0x01, 0x10]);
        assert_eq!(per[0].payload[0], 0x6A);

        // 3. ReadMemoryByAddress (`0x23`) + WriteMemoryByAddress (`0x3D`)
        let m0 = lr4.exchange_pdu(ecm, &[0x23, 0x12, 0x00, 0x00, 0x11]);
        assert_eq!(&m0[0].payload[1..], lr4.vin.as_bytes());
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x3D, 0x12, 0x00, 0x40, 0x04, 0xDE, 0xAD, 0xBE, 0xEF])[0]
                .payload[0],
            0x7D
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x23, 0x12, 0x00, 0x40, 0x04])[0].payload,
            vec![0x63, 0xDE, 0xAD, 0xBE, 0xEF]
        );

        // 4. Flash Transfer (`0x34` -> `0x36` -> `0x37`) + CommControl (`0x28`) + ControlDTCSetting (`0x85`)
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x28, 0x03, 0x01])[0].payload,
            vec![0x68, 0x03]
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x85, 0x02])[0].payload,
            vec![0xC5, 0x02]
        );
        assert!(!lr4.inject_dtc("ECM", make_dtc("P0300", 0x00, 0x09))); // suppressed while 0x85 OFF
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x85, 0x01])[0].payload,
            vec![0xC5, 0x01]
        );
        assert!(lr4.inject_dtc("ECM", make_dtc("P0300", 0x00, 0x09)));
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x34, 0x00, 0x22, 0x00, 0x00, 0x00, 0x08])[0].payload[0],
            0x74
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x36, 0x01, 1, 2, 3, 4])[0].payload,
            vec![0x76, 0x01]
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x36, 0x02, 5, 6, 7, 8])[0].payload,
            vec![0x76, 0x02]
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x37])[0].payload,
            vec![0x77, 0x00, 0x08, 36]
        );

        // 5. Extended 0x19 subfunctions (0x03, 0x07, 0x0B..0x0E) + SSM 0xA8 + GMLAN 0xA9/0xAA + Ford 0xB1
        assert_eq!(lr4.exchange_pdu(ecm, &[0x19, 0x03])[0].payload[0], 0x59);
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0x19, 0x07, 0xFF, 0xFF])[0].payload[0],
            0x59
        );
        assert_eq!(lr4.exchange_pdu(ecm, &[0x19, 0x0B])[0].payload[0], 0x59);
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0xA8, 0x00, 0x00, 0x00, 0x00])[0].payload,
            vec![0xE8, b'S']
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0xA9, 0x81, 0xFF])[0].payload[0],
            0xE9
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0xAA, 0x01, 0x01])[0].payload[0],
            0xEA
        );
        assert_eq!(
            lr4.exchange_pdu(ecm, &[0xB1, 0x01, 0x02])[0].payload[0],
            0xF1
        );

        // 6. Dynamic telemetry physics updates both Mode 01 and OBD-over-UDS 0xF4xx
        lr4.tick_simulation(1, 500, 65, 2);
        let spd = lr4.exchange_pdu(ecm, &[0x22, 0xF4, 0x0D]);
        assert_eq!(spd[0].payload, vec![0x62, 0xF4, 0x0D, 65]);
    }
}
