//! Clean-room `#![no_std]` zero-alloc per-brand diagnostic protocol profiles.
//!
//! Summarizes factual ISO 15765-4 / ISO 14229-1 (UDS) / ISO 14230-3 (KWP2000)
//! wire parameters and per-brand protocol quirks verified against real hardware
//! and multi-brand virtual vehicles so consumers never have to hardcode brand switches.

use canopy_proto::{Brand, CanId, LinkConfig};

/// Factual diagnostic wire-protocol profile and quirk table for a vehicle brand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandProtocolProfile {
    pub brand: Brand,
    /// Primary UDS `0x19 0x02 <mask>` status mask used by OEM tooling.
    pub uds_dtc_status_mask: u8,
    /// Optional KWP2000-on-CAN extended diagnostic session (`0x10 <subfunc>`).
    pub kwp_session: Option<u8>,
    /// Optional KWP2000 `0x1A <opt>` VIN identification option (e.g. `0x88` Nissan, `0x90` VAG/PSA/MB).
    pub kwp_vin_1a_opt: Option<u8>,
    /// Optional KWP2000 `0x21 <lid>` VIN local identifier (e.g. `0x81` Nissan/Renault, `0xB0` PSA).
    pub kwp_vin_21_lid: Option<u8>,
    /// Whether the brand commonly uses ISO 14230-3 `0x18` ReadDTCByStatus on legacy ECUs.
    pub supports_kwp_18_dtc: bool,
    /// Primary KWP `0x18 <subfunc> 0xFF 0x00` status-of-DTC subfunction (`0x00` or `0x02`).
    pub kwp_dtc_18_subfunc: u8,
    /// Whether legacy ECUs on this brand fall back to KWP `0x13` ReadDiagnosticTroubleCodes.
    pub supports_kwp_13_dtc: bool,
    /// Primary OEM gateway / body ECU 11-bit CAN `(tx_id, rx_id)` if distinct from ECM `0x7E0/0x7E8`.
    pub gateway_can_11: Option<(u16, u16)>,
    /// Whether the brand uses 29-bit extended CAN addressing for OBD/UDS (e.g. Honda, JLR 29-bit).
    pub uses_extended_can_29: bool,
    /// Whether the brand uses ISO 15765-2 extended addressing (1-byte address prefix: Toyota `0x750`, BMW `0x6F1`).
    pub uses_iso_extended_addr: bool,
    /// Whether body/comfort customization uses Toyota's `0xA8 0x03` TLV mask (compressed `0x21` read, expanded `0x3B` write).
    pub uses_toyota_a8_customize: bool,
    /// Whether extended addressing is asymmetric (`0x6F1:<ec> -> 0x6<ec>:F1`, BMW E/F/G-series).
    pub uses_bmw_asymmetric_gateway: bool,
    /// Whether secondary body/comfort ECUs live on MS-CAN 125 kbps pins 3/11 (JLR, Ford, Mazda, Volvo).
    pub has_ms_can_125k: bool,
    /// Whether secondary body ECUs live on GM Single-Wire CAN 33.3 kbps pin 1 (GM, Opel, Holden, Saab).
    pub has_sw_can_33k: bool,
    /// Recommended ISO-TP Flow Control `STmin` separation time in ms for ELM327/BLE adapters
    /// (e.g. `20 ms` on JLR to prevent BLE buffer overflows on 451-byte CCF blocks).
    pub isotp_stmin_ms: u8,
}

impl BrandProtocolProfile {
    const fn base(brand: Brand, uds_dtc_status_mask: u8) -> Self {
        Self {
            brand,
            uds_dtc_status_mask,
            kwp_session: None,
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            kwp_dtc_18_subfunc: 0x00,
            supports_kwp_13_dtc: false,
            gateway_can_11: None,
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
            uses_toyota_a8_customize: false,
            uses_bmw_asymmetric_gateway: false,
            has_ms_can_125k: false,
            has_sw_can_33k: false,
            isotp_stmin_ms: 0x05,
        }
    }

    /// Standard functional OBD-II broadcast CAN ID for this brand (`0x7DF` or `0x18DB33F1`).
    pub const fn functional_id(self) -> CanId {
        if self.uses_extended_can_29 {
            CanId::OBD_FUNCTIONAL_29
        } else {
            CanId::OBD_FUNCTIONAL_11
        }
    }

    /// Primary link-layer configuration for this brand.
    pub const fn default_link(self) -> LinkConfig {
        if self.uses_extended_can_29 {
            LinkConfig::EXT_CAN_500K
        } else {
            LinkConfig::STANDARD_HS_CAN_500K
        }
    }

    /// Preferred extended diagnostic session subfunction (`0x10 <subfunc>`), honoring brand KWP quirks.
    pub const fn extended_session_subfunc(self) -> u8 {
        match self.kwp_session {
            Some(sub) => sub,
            None => 0x03,
        }
    }

    /// Matching default diagnostic session subfunction (`0x10 <subfunc>`) to leave the ECU cleanly.
    pub const fn default_session_subfunc(self) -> u8 {
        if self.kwp_session.is_some() {
            0x81
        } else {
            0x01
        }
    }
}

/// Zero-allocation lookup of a brand's verified diagnostic protocol profile.
pub const fn brand_protocol_profile(brand: Brand) -> BrandProtocolProfile {
    match brand {
        Brand::Jlr => BrandProtocolProfile {
            kwp_session: Some(0x81),
            gateway_can_11: Some((0x726, 0x72E)),
            has_ms_can_125k: true,
            isotp_stmin_ms: 0x14, // 20 ms paces 451B L319 CCF transfers over BLE ELM327
            ..BrandProtocolProfile::base(brand, 0xAF)
        },
        Brand::Toyota => BrandProtocolProfile {
            gateway_can_11: Some((0x700, 0x708)),
            uses_iso_extended_addr: true,
            uses_toyota_a8_customize: true,
            ..BrandProtocolProfile::base(brand, 0x0D)
        },
        Brand::Nissan => BrandProtocolProfile {
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x88),
            kwp_vin_21_lid: Some(0x81),
            supports_kwp_18_dtc: true,
            kwp_dtc_18_subfunc: 0x02,
            supports_kwp_13_dtc: true,
            gateway_can_11: Some((0x745, 0x765)),
            ..BrandProtocolProfile::base(brand, 0xAF)
        },
        Brand::Honda => BrandProtocolProfile {
            uses_extended_can_29: true,
            ..BrandProtocolProfile::base(brand, 0x08)
        },
        Brand::Vag => BrandProtocolProfile {
            kwp_session: Some(0x89),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            kwp_dtc_18_subfunc: 0x02,
            gateway_can_11: Some((0x710, 0x77A)),
            ..BrandProtocolProfile::base(brand, 0x08)
        },
        Brand::Bmw => BrandProtocolProfile {
            gateway_can_11: Some((0x6F1, 0x629)),
            uses_iso_extended_addr: true,
            uses_bmw_asymmetric_gateway: true,
            ..BrandProtocolProfile::base(brand, 0xFF)
        },
        Brand::MercedesBenz | Brand::Sprinter => BrandProtocolProfile {
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            kwp_dtc_18_subfunc: 0x02,
            gateway_can_11: Some((0x602, 0x480)),
            ..BrandProtocolProfile::base(brand, 0x0D)
        },
        Brand::Ford => BrandProtocolProfile {
            kwp_session: Some(0x81),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            has_ms_can_125k: true,
            ..BrandProtocolProfile::base(brand, 0x0C)
        },
        Brand::Volvo => BrandProtocolProfile {
            gateway_can_11: Some((0x726, 0x72E)),
            has_ms_can_125k: true,
            ..BrandProtocolProfile::base(brand, 0x0C)
        },
        Brand::Gm | Brand::Opel => BrandProtocolProfile {
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x688, 0x6A8)),
            has_sw_can_33k: true,
            ..BrandProtocolProfile::base(brand, 0x09)
        },
        Brand::Psa => BrandProtocolProfile {
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: Some(0xB0),
            supports_kwp_13_dtc: true,
            gateway_can_11: Some((0x752, 0x652)),
            ..BrandProtocolProfile::base(brand, 0x09)
        },
        Brand::Fiat => BrandProtocolProfile {
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x620, 0x504)),
            ..BrandProtocolProfile::base(brand, 0x0D)
        },
        Brand::Renault => BrandProtocolProfile {
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: Some(0x81),
            supports_kwp_18_dtc: true,
            supports_kwp_13_dtc: true,
            gateway_can_11: Some((0x745, 0x765)),
            ..BrandProtocolProfile::base(brand, 0x3B)
        },
        Brand::Hyundai => BrandProtocolProfile {
            kwp_session: Some(0x81),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x7A0, 0x7A8)),
            ..BrandProtocolProfile::base(brand, 0x08)
        },
        Brand::Mazda => BrandProtocolProfile {
            kwp_session: Some(0x81),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            has_ms_can_125k: true,
            ..BrandProtocolProfile::base(brand, 0x8F)
        },
        Brand::Mitsubishi => BrandProtocolProfile {
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            ..BrandProtocolProfile::base(brand, 0x08)
        },
        Brand::Porsche => BrandProtocolProfile {
            kwp_session: Some(0x89),
            kwp_vin_1a_opt: Some(0x9B),
            supports_kwp_18_dtc: true,
            kwp_dtc_18_subfunc: 0x02,
            gateway_can_11: Some((0x710, 0x77A)),
            ..BrandProtocolProfile::base(brand, 0x08)
        },
        Brand::Subaru => BrandProtocolProfile {
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x88),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x752, 0x75A)),
            ..BrandProtocolProfile::base(brand, 0xAF)
        },
        Brand::Chrysler => BrandProtocolProfile {
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x620, 0x504)),
            ..BrandProtocolProfile::base(brand, 0x0D)
        },
        Brand::Smart => BrandProtocolProfile {
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            ..BrandProtocolProfile::base(brand, 0x0C)
        },
        Brand::Holden | Brand::Saab => BrandProtocolProfile {
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            has_sw_can_33k: true,
            ..BrandProtocolProfile::base(brand, 0xFF)
        },
        Brand::Suzuki | Brand::Daewoo | Brand::Isuzu | Brand::GenericObd => BrandProtocolProfile {
            kwp_vin_1a_opt: Some(0x90),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            ..BrandProtocolProfile::base(brand, 0xFF)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_28_brands_have_protocol_profiles() {
        for &b in Brand::ALL {
            let p = brand_protocol_profile(b);
            assert_eq!(p.brand, b);
            assert_ne!(p.uds_dtc_status_mask, 0);
        }
        assert!(brand_protocol_profile(Brand::Honda).uses_extended_can_29);
        assert_eq!(
            brand_protocol_profile(Brand::Honda).functional_id(),
            CanId::OBD_FUNCTIONAL_29
        );
        assert!(brand_protocol_profile(Brand::Bmw).uses_iso_extended_addr);
        assert!(brand_protocol_profile(Brand::Bmw).uses_bmw_asymmetric_gateway);
        assert!(brand_protocol_profile(Brand::Toyota).uses_iso_extended_addr);
        assert!(brand_protocol_profile(Brand::Toyota).uses_toyota_a8_customize);
        assert!(brand_protocol_profile(Brand::Jlr).has_ms_can_125k);
        assert_eq!(brand_protocol_profile(Brand::Jlr).isotp_stmin_ms, 0x14);
        assert!(brand_protocol_profile(Brand::Gm).has_sw_can_33k);
        assert_eq!(
            brand_protocol_profile(Brand::Nissan).extended_session_subfunc(),
            0xC0
        );
        assert_eq!(
            brand_protocol_profile(Brand::Psa).gateway_can_11,
            Some((0x752, 0x652))
        );
        assert_eq!(
            brand_protocol_profile(Brand::MercedesBenz).gateway_can_11,
            Some((0x602, 0x480))
        );
    }
}
