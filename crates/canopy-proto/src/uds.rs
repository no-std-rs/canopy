//! ISO 14229-1 UDS definitions, Negative Response Codes, and strict read-only guardrails.

/// Standard UDS Service Identifiers (SIDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum UdsService {
    DiagnosticSessionControl = 0x10,
    EcuReset = 0x11,
    ClearDiagnosticInformation = 0x14,
    ReadDtcInformation = 0x19,
    ReadDataByIdentifier = 0x22,
    ReadMemoryByAddress = 0x23,
    SecurityAccess = 0x27,
    CommunicationControl = 0x28,
    WriteDataByIdentifier = 0x2E,
    InputOutputControlByIdentifier = 0x2F,
    RoutineControl = 0x31,
    RequestDownload = 0x34,
    RequestUpload = 0x35,
    TransferData = 0x36,
    RequestTransferExit = 0x37,
    WriteMemoryByAddress = 0x3D,
    TesterPresent = 0x3E,
    ControlDtcSetting = 0x85,
}

/// Standard ISO 14229-1 DIDs (Data Identifiers).
pub mod did {
    pub const DIAGNOSTIC_ID_INFO: u16 = 0xF100;
    pub const ECU_CORE_ASSEMBLY: u16 = 0xF111;
    pub const ECU_DELIVERY_ASSEMBLY: u16 = 0xF113;
    pub const BOOT_SOFTWARE_ID: u16 = 0xF180;
    pub const ACTIVE_DIAGNOSTIC_SESSION: u16 = 0xF186;
    pub const SPARE_PART_NUMBER: u16 = 0xF187;
    pub const ECU_SOFTWARE_NUMBER: u16 = 0xF188;
    pub const ECU_SOFTWARE_VERSION: u16 = 0xF189;
    pub const SYSTEM_SUPPLIER_ID: u16 = 0xF18A;
    pub const ECU_MANUFACTURING_DATE: u16 = 0xF18B;
    pub const ECU_SERIAL_NUMBER: u16 = 0xF18C;
    pub const VIN: u16 = 0xF190;
    pub const ECU_HARDWARE_NUMBER: u16 = 0xF191;
    pub const SUPPLIER_HW_NUMBER: u16 = 0xF192;
    pub const SUPPLIER_HW_VERSION: u16 = 0xF193;
    pub const SUPPLIER_SW_NUMBER: u16 = 0xF194;
    pub const SUPPLIER_SW_VERSION: u16 = 0xF195;
    pub const SYSTEM_NAME_OR_ENGINE_TYPE: u16 = 0xF197;
    pub const ODX_FILE_IDENTIFIER: u16 = 0xF19E;
    pub const VEHICLE_CONFIG_ID: u16 = 0xF1A0;
    // ISO 14229-1 / SAE J1979 OBD-over-UDS Data Identifiers (0xF400..0xF4FF)
    pub const OBD_COOLANT_TEMP: u16 = 0xF405;
    pub const OBD_ENGINE_RPM: u16 = 0xF40C;
    pub const OBD_VEHICLE_SPEED: u16 = 0xF40D;
    pub const OBD_CONTROL_MODULE_VOLTAGE: u16 = 0xF442;
}

/// ISO 14229-1 Negative Response Codes (`0x7F <sid> <nrc>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NegativeResponseCode {
    GeneralReject = 0x10,
    ServiceNotSupported = 0x11,
    SubFunctionNotSupported = 0x12,
    IncorrectMessageLengthOrInvalidFormat = 0x13,
    ResponseTooLong = 0x14,
    BusyRepeatRequest = 0x21,
    ConditionsNotCorrect = 0x22,
    RequestSequenceError = 0x24,
    RequestOutOfRange = 0x31,
    SecurityAccessDenied = 0x33,
    InvalidKey = 0x35,
    ExceededNumberOfAttempts = 0x36,
    RequiredTimeDelayNotExpired = 0x37,
    GeneralProgrammingFailure = 0x72,
    RequestCorrectlyReceivedResponsePending = 0x78,
    SubFunctionNotSupportedInActiveSession = 0x7E,
    ServiceNotSupportedInActiveSession = 0x7F,
}

impl NegativeResponseCode {
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x10 => Some(Self::GeneralReject),
            0x11 => Some(Self::ServiceNotSupported),
            0x12 => Some(Self::SubFunctionNotSupported),
            0x13 => Some(Self::IncorrectMessageLengthOrInvalidFormat),
            0x14 => Some(Self::ResponseTooLong),
            0x21 => Some(Self::BusyRepeatRequest),
            0x22 => Some(Self::ConditionsNotCorrect),
            0x24 => Some(Self::RequestSequenceError),
            0x31 => Some(Self::RequestOutOfRange),
            0x33 => Some(Self::SecurityAccessDenied),
            0x35 => Some(Self::InvalidKey),
            0x36 => Some(Self::ExceededNumberOfAttempts),
            0x37 => Some(Self::RequiredTimeDelayNotExpired),
            0x72 => Some(Self::GeneralProgrammingFailure),
            0x78 => Some(Self::RequestCorrectlyReceivedResponsePending),
            0x7E => Some(Self::SubFunctionNotSupportedInActiveSession),
            0x7F => Some(Self::ServiceNotSupportedInActiveSession),
            _ => None,
        }
    }

    /// Human-readable short name for diagnostics and logging.
    pub const fn name(self) -> &'static str {
        match self {
            Self::GeneralReject => "GeneralReject",
            Self::ServiceNotSupported => "ServiceNotSupported",
            Self::SubFunctionNotSupported => "SubFunctionNotSupported",
            Self::IncorrectMessageLengthOrInvalidFormat => "IncorrectMessageLengthOrInvalidFormat",
            Self::ResponseTooLong => "ResponseTooLong",
            Self::BusyRepeatRequest => "BusyRepeatRequest",
            Self::ConditionsNotCorrect => "ConditionsNotCorrect",
            Self::RequestSequenceError => "RequestSequenceError",
            Self::RequestOutOfRange => "RequestOutOfRange",
            Self::SecurityAccessDenied => "SecurityAccessDenied",
            Self::InvalidKey => "InvalidKey",
            Self::ExceededNumberOfAttempts => "ExceededNumberOfAttempts",
            Self::RequiredTimeDelayNotExpired => "RequiredTimeDelayNotExpired",
            Self::GeneralProgrammingFailure => "GeneralProgrammingFailure",
            Self::RequestCorrectlyReceivedResponsePending => "ResponsePending",
            Self::SubFunctionNotSupportedInActiveSession => {
                "SubFunctionNotSupportedInActiveSession"
            }
            Self::ServiceNotSupportedInActiveSession => "ServiceNotSupportedInActiveSession",
        }
    }
}

/// Parsed UDS/KWP application-layer response classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdsResponse<'a> {
    /// Positive response (`sid = request_sid + 0x40`) with trailing payload bytes.
    Positive { pos_sid: u8, payload: &'a [u8] },
    /// Transient `0x7F <req_sid> 0x78` (`ResponsePending`) — caller must wait for final reply.
    ResponsePending { req_sid: u8 },
    /// Final negative response (`0x7F <req_sid> <nrc>`).
    Negative {
        req_sid: u8,
        nrc: Option<NegativeResponseCode>,
        raw_nrc: u8,
    },
    /// Empty or truncated frame.
    Malformed,
}

/// Classify a raw UDS/KWP PDU into Positive, transient `NRC 0x78` ResponsePending, or Negative.
pub const fn parse_uds_response(raw: &[u8]) -> UdsResponse<'_> {
    if raw.is_empty() {
        return UdsResponse::Malformed;
    }
    if raw[0] == 0x7F {
        if raw.len() < 3 {
            return UdsResponse::Malformed;
        }
        let req_sid = raw[1];
        let raw_nrc = raw[2];
        if raw_nrc == 0x78 {
            return UdsResponse::ResponsePending { req_sid };
        }
        return UdsResponse::Negative {
            req_sid,
            nrc: NegativeResponseCode::from_byte(raw_nrc),
            raw_nrc,
        };
    }
    let (_, payload) = raw.split_at(1);
    UdsResponse::Positive {
        pos_sid: raw[0],
        payload,
    }
}

/// Returns `true` if `raw` is a transient `0x7F <sid> 0x78` (`ResponsePending`) PDU.
pub const fn is_response_pending(raw: &[u8]) -> bool {
    matches!(parse_uds_response(raw), UdsResponse::ResponsePending { .. })
}

/// Returns `true` if `raw` indicates the ECU dropped back to default session (`NRC 0x7E` / `0x7F`, e.g. KWP P3 timeout).
pub const fn is_session_timeout_nrc(raw: &[u8]) -> bool {
    matches!(
        parse_uds_response(raw),
        UdsResponse::Negative {
            raw_nrc: 0x7E | 0x7F,
            ..
        }
    )
}

/// Returns `true` if `raw` is a functional-broadcast NRC (`0x11`/`0x12`/`0x31`) that ISO 15765-4 suppresses.
pub const fn is_functional_suppressible_nrc(raw: &[u8]) -> bool {
    matches!(
        parse_uds_response(raw),
        UdsResponse::Negative {
            raw_nrc: 0x11 | 0x12 | 0x31,
            ..
        }
    )
}

/// Strip leading/trailing NUL (`0x00`), `0xFF`, control chars, and whitespace from ECU ASCII DIDs/VINs.
///
/// Real ECUs frequently pad `0xF187` / `0xF189` / `0xF190` / `0xF191` with `\0` or `0xFF` bytes.
pub fn sanitize_ascii_ident(bytes: &[u8]) -> Option<&str> {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && (bytes[start] <= 0x20 || bytes[start] >= 0x7F) {
        start += 1;
    }
    while end > start && (bytes[end - 1] <= 0x20 || bytes[end - 1] >= 0x7F) {
        end -= 1;
    }
    if start == end {
        return None;
    }
    let slice = &bytes[start..end];
    if slice.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        core::str::from_utf8(slice).ok()
    } else {
        None
    }
}

/// Structurally read-only UDS requests permitted for safe vehicle observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdsReadRequest {
    /// `0x10 0x01` (Default) or `0x10 0x03` (Extended read-only session).
    SessionControl { extended: bool },
    /// `0x19 0x01 <mask>` — reportNumberOfDTCByStatusMask.
    ReadDtcCountByStatusMask(u8),
    /// `0x19 0x02 <mask>` — reportDTCByStatusMask.
    ReadDtcByStatusMask(u8),
    /// `0x19 0x0A` — reportSupportedDTC.
    ReadSupportedDtcs,
    /// `0x22 <did_hi> <did_lo>` — ReadDataByIdentifier.
    ReadDataByIdentifier(u16),
    /// `0x3E 0x00` (or `0x80` suppress positive response) — TesterPresent.
    TesterPresent { suppress_response: bool },
}

impl UdsReadRequest {
    pub fn encode(&self, out: &mut [u8; 4]) -> usize {
        match *self {
            Self::SessionControl { extended } => {
                out[0] = 0x10;
                out[1] = if extended { 0x03 } else { 0x01 };
                2
            }
            Self::ReadDtcCountByStatusMask(mask) => {
                out[0] = 0x19;
                out[1] = 0x01;
                out[2] = mask;
                3
            }
            Self::ReadDtcByStatusMask(mask) => {
                out[0] = 0x19;
                out[1] = 0x02;
                out[2] = mask;
                3
            }
            Self::ReadSupportedDtcs => {
                out[0] = 0x19;
                out[1] = 0x0A;
                2
            }
            Self::ReadDataByIdentifier(did) => {
                out[0] = 0x22;
                let [hi, lo] = did.to_be_bytes();
                out[1] = hi;
                out[2] = lo;
                3
            }
            Self::TesterPresent { suppress_response } => {
                out[0] = 0x3E;
                out[1] = if suppress_response { 0x80 } else { 0x00 };
                2
            }
        }
    }
}

/// Violation returned when a raw payload attempts a mutating or forbidden diagnostic service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyViolation {
    EmptyPayload,
    MutatingObdMode(u8),
    ForbiddenUdsService(u8),
    ForbiddenSessionType(u8),
    ForbiddenSubFunction { sid: u8, sub: u8 },
}

/// Strictly validate that a raw OBD-II or UDS application payload is read-only.
///
/// Permits:
/// - OBD-II Modes `0x01`, `0x02`, `0x03`, `0x06`, `0x07`, `0x09`, `0x0A`
/// - UDS `0x10` (only subfunctions `0x01` Default and `0x03` Extended; blocks `0x02` Programming!)
/// - UDS `0x19` (ReadDTCInformation)
/// - KWP2000 `0x17`/`0x18` (ReadDTCByStatus), `0x1A` (ReadEcuIdentification), `0x21` (ReadDataByLocalIdentifier)
/// - UDS `0x22` (ReadDataByIdentifier)
/// - UDS `0x3E` (TesterPresent)
///
/// Rejects all clearing, writing, security unlock, reset, routine control, IO actuation,
/// and firmware flashing commands.
pub fn check_read_only_uds(payload: &[u8]) -> Result<(), ReadOnlyViolation> {
    let &sid = payload.first().ok_or(ReadOnlyViolation::EmptyPayload)?;
    match sid {
        // Read-only SAE J1979 OBD-II modes
        0x01 | 0x02 | 0x03 | 0x06 | 0x07 | 0x09 | 0x0A => Ok(()),
        // Mutating OBD-II modes (0x04 Clear DTCs, 0x08 Actuator control)
        0x04 | 0x08 => Err(ReadOnlyViolation::MutatingObdMode(sid)),
        // UDS / KWP2000 DiagnosticSessionControl:
        // Permit UDS Default (0x01) & Extended (0x03) plus verified read-only KWP2000 diagnostic
        // sessions (0x81 KWP Default, 0x89 VAG, 0x92 Mercedes/Fiat/Chrysler, 0xC0 Nissan/Renault/Subaru).
        // Strictly block UDS Programming (0x02), KWP Programming (0x85), and unknown sessions!
        0x10 => {
            let raw_sub = payload.get(1).copied().unwrap_or(0);
            match raw_sub {
                0x01 | 0x03 | 0x81 | 0x83 | 0x89 | 0x92 | 0xC0 => Ok(()),
                other => Err(ReadOnlyViolation::ForbiddenSessionType(other & 0x7F)),
            }
        }
        // UDS ReadDTCInformation/ReadDID/ReadMemory/Periodic/TesterPresent,
        // KWP2000 ReadDTC (0x13/0x17/0x18)/ReadEcuId/ReadLocalId/StartStopComm/Timing,
        // GMLAN ReadDiag/ReadPacket, Subaru SSM ReadSingleAddress
        0x13 | 0x17 | 0x18 | 0x19 | 0x1A | 0x21 | 0x22 | 0x23 | 0x2A | 0x3E | 0x81 | 0x82
        | 0x83 | 0xA8 | 0xA9 | 0xAA => Ok(()),
        // Everything else (0x11 EcuReset, 0x14 ClearDTC, 0x27 SecurityAccess, 0x2E WriteDID,
        // 0x2F IOControl, 0x31 RoutineControl, 0x34..0x37 Flash, 0x3D WriteMem, 0x85 ControlDTC...)
        other => Err(ReadOnlyViolation::ForbiddenUdsService(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_mutating_services() {
        assert_eq!(check_read_only_uds(&[0x01, 0x0C]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x09, 0x02]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x10, 0x03]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x13]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x19, 0x02, 0xFF]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x1A, 0x90]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x21, 0x81]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x22, 0xF1, 0x90]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x3E]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x3E, 0x80]), Ok(()));
        assert_eq!(
            check_read_only_uds(&[0x23, 0x14, 0x00, 0x00, 0x00, 0x00, 0x10]),
            Ok(())
        );
        assert_eq!(check_read_only_uds(&[0x2A, 0x01, 0x01]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x81]), Ok(()));
        assert_eq!(check_read_only_uds(&[0xA9, 0x81, 0x12]), Ok(()));
        assert_eq!(check_read_only_uds(&[0xA8, 0x00, 0x00, 0x00, 0x08]), Ok(()));

        assert_eq!(
            check_read_only_uds(&[
                0x34, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00
            ]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x34))
        );
        assert_eq!(
            check_read_only_uds(&[0x36, 0x01, 0xAA]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x36))
        );
        assert_eq!(
            check_read_only_uds(&[0x37]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x37))
        );
        assert_eq!(
            check_read_only_uds(&[0x3B, 0x18, 0x01]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x3B))
        );
        assert_eq!(
            check_read_only_uds(&[0x85, 0x02]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x85))
        );
        assert_eq!(
            check_read_only_uds(&[0x28, 0x03, 0x01]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x28))
        );
        assert_eq!(
            check_read_only_uds(&[0xAE, 0x10, 0x01]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0xAE))
        );

        assert_eq!(
            check_read_only_uds(&[0x04]),
            Err(ReadOnlyViolation::MutatingObdMode(0x04))
        );
        assert_eq!(
            check_read_only_uds(&[0x10, 0x02]),
            Err(ReadOnlyViolation::ForbiddenSessionType(0x02))
        );
        assert_eq!(
            check_read_only_uds(&[0x14, 0xFF, 0xFF, 0xFF]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x14))
        );
        assert_eq!(
            check_read_only_uds(&[0x2E, 0xF1, 0x90, 0x41]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x2E))
        );
        assert_eq!(
            check_read_only_uds(&[0x31, 0x01, 0xFF, 0x00]),
            Err(ReadOnlyViolation::ForbiddenUdsService(0x31))
        );
        // Verified read-only KWP2000 diagnostic sessions allowed; KWP Programming (0x85) blocked!
        assert_eq!(check_read_only_uds(&[0x10, 0x81]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x10, 0x89]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x10, 0x92]), Ok(()));
        assert_eq!(check_read_only_uds(&[0x10, 0xC0]), Ok(()));
        assert_eq!(
            check_read_only_uds(&[0x10, 0x85]),
            Err(ReadOnlyViolation::ForbiddenSessionType(0x05))
        );
    }

    #[test]
    fn encodes_protocol_quirk_helpers() {
        use crate::{AddressingMode, CanId, EcuAddress, LinkConfig};

        // 29-bit ELM327 header split (ATCP + 6-hex ATSH)
        assert_eq!(
            CanId::Standard(0x7E0).elm327_tx_header_parts(),
            (None, 0x7E0)
        );
        assert_eq!(
            CanId::Extended(0x18DA_10F1).elm327_tx_header_parts(),
            (Some(0x18), 0xDA_10F1)
        );

        // STN2120 protocol mappings
        assert_eq!(LinkConfig::MS_CAN_125K.stn_protocol_cmd(), Some("STP53"));
        assert_eq!(LinkConfig::SW_CAN_33K3.stn_protocol_cmd(), Some("STP63"));
        assert_eq!(
            LinkConfig::EXT_CAN_500K.elm327_protocol_cmd(),
            Some("ATSP7")
        );

        // Toyota symmetric & BMW asymmetric extended gateways
        let toy = EcuAddress::toyota_gateway(0x750, 0x758, 0xB5);
        assert_eq!(
            toy.addressing,
            AddressingMode::Extended {
                tx_ext: 0xB5,
                rx_ext: 0xB5
            }
        );
        let bmw = EcuAddress::bmw_gateway(0x12);
        assert_eq!(bmw.tx_id, CanId::Standard(0x6F1));
        assert_eq!(bmw.rx_id, CanId::Standard(0x612));
        assert_eq!(
            bmw.addressing,
            AddressingMode::Extended {
                tx_ext: 0x12,
                rx_ext: 0xF1
            }
        );

        // UDS response classification & NUL/0xFF ASCII sanitization
        assert!(is_response_pending(&[0x7F, 0x3B, 0x78]));
        assert!(is_session_timeout_nrc(&[0x7F, 0x3B, 0x7F]));
        assert!(is_functional_suppressible_nrc(&[0x7F, 0x22, 0x31]));
        assert_eq!(
            sanitize_ascii_ident(b"\x00  SALAK2D40CA000001\x00\xFF "),
            Some("SALAK2D40CA000001")
        );
    }
}
