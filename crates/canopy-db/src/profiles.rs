//! Clean-room `#![no_std]` zero-alloc per-brand diagnostic protocol profiles.
//!
//! Summarizes factual ISO 15765-4 / ISO 14229-1 (UDS) / ISO 14230-3 (KWP2000)
//! wire parameters verified against multi-brand virtual vehicles.

use canopy_proto::Brand;

/// Factual read-only diagnostic wire-protocol profile for a vehicle brand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandProtocolProfile {
    pub brand: Brand,
    /// Primary UDS `0x19 0x02 <mask>` status mask used by OEM tooling.
    pub uds_dtc_status_mask: u8,
    /// Optional KWP2000-on-CAN extended diagnostic session (`0x10 <subfunc>`).
    pub kwp_session: Option<u8>,
    /// Optional KWP2000 `0x1A <opt>` VIN identification option (e.g. `0x90`).
    pub kwp_vin_1a_opt: Option<u8>,
    /// Optional KWP2000 `0x21 <lid>` VIN local identifier (e.g. `0x81` or `0xB0`).
    pub kwp_vin_21_lid: Option<u8>,
    /// Whether the brand commonly uses ISO 14230-3 `0x18` ReadDTCByStatus on legacy ECUs.
    pub supports_kwp_18_dtc: bool,
    /// Primary OEM gateway / body ECU 11-bit CAN `(tx_id, rx_id)` if distinct from ECM `0x7E0/0x7E8`.
    pub gateway_can_11: Option<(u16, u16)>,
    /// Whether the brand uses 29-bit extended CAN addressing for OBD/UDS (e.g. Honda).
    pub uses_extended_can_29: bool,
    /// Whether the brand uses ISO 15765-2 extended addressing (1-byte target address prefix, e.g. BMW `0x6F1`).
    pub uses_iso_extended_addr: bool,
}

/// Zero-allocation lookup of a brand's verified diagnostic protocol profile.
pub const fn brand_protocol_profile(brand: Brand) -> BrandProtocolProfile {
    match brand {
        Brand::Jlr => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0xAF,
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Toyota => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0D,
            kwp_session: None,
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            gateway_can_11: Some((0x700, 0x708)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Nissan => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0xAF,
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x88),
            kwp_vin_21_lid: Some(0x81),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x745, 0x765)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Honda => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x08,
            kwp_session: None,
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            gateway_can_11: None,
            uses_extended_can_29: true,
            uses_iso_extended_addr: false,
        },
        Brand::Vag => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x08,
            kwp_session: Some(0x89),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x710, 0x77A)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Bmw => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0xFF,
            kwp_session: None,
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            gateway_can_11: Some((0x6F1, 0x629)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: true,
        },
        Brand::MercedesBenz | Brand::Sprinter => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0D,
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x602, 0x480)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Ford => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0C,
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Volvo => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0C,
            kwp_session: None,
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: false,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Gm | Brand::Opel => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x09,
            kwp_session: None,
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x688, 0x6A8)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Psa => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x09,
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: Some(0xB0),
            supports_kwp_18_dtc: false,
            gateway_can_11: Some((0x752, 0x652)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Fiat => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0D,
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x620, 0x504)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Renault => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x3B,
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: Some(0x81),
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x745, 0x765)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Hyundai => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x08,
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x7A0, 0x7A8)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Mazda => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x8F,
            kwp_session: Some(0x81),
            kwp_vin_1a_opt: None,
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Mitsubishi => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x08,
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Porsche => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x08,
            kwp_session: Some(0x89),
            kwp_vin_1a_opt: Some(0x9B),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x710, 0x77A)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Subaru => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0xAF,
            kwp_session: Some(0xC0),
            kwp_vin_1a_opt: Some(0x88),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x752, 0x75A)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Chrysler => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0D,
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x620, 0x504)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Smart => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0x0C,
            kwp_session: Some(0x92),
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
        },
        Brand::Suzuki
        | Brand::Daewoo
        | Brand::Holden
        | Brand::Isuzu
        | Brand::Saab
        | Brand::GenericObd => BrandProtocolProfile {
            brand,
            uds_dtc_status_mask: 0xFF,
            kwp_session: None,
            kwp_vin_1a_opt: Some(0x90),
            kwp_vin_21_lid: None,
            supports_kwp_18_dtc: true,
            gateway_can_11: Some((0x726, 0x72E)),
            uses_extended_can_29: false,
            uses_iso_extended_addr: false,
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
        assert!(brand_protocol_profile(Brand::Bmw).uses_iso_extended_addr);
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
