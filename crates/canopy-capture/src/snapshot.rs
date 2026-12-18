//! Immutable read-only vehicle diagnostic capture snapshot structures.

use alloc::{string::String, vec::Vec};
use canopy_proto::{Brand, CanId, PidValue, UdsDtc};

#[derive(Debug, Clone, PartialEq)]
pub struct PidSample {
    pub pid: u8,
    pub name: &'static str,
    pub unit: &'static str,
    pub value: f32,
}

impl From<PidValue> for PidSample {
    fn from(v: PidValue) -> Self {
        Self {
            pid: v.pid,
            name: v.name,
            unit: v.unit,
            value: v.value,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EcuSnapshot {
    pub name: String,
    pub subsystem: String,
    pub request_id: CanId,
    pub response_id: CanId,
    pub part_number: Option<String>,
    pub sw_version: Option<String>,
    pub hw_version: Option<String>,
    pub dtcs: Vec<UdsDtc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VehicleSnapshot {
    pub brand: Brand,
    pub vin: Option<String>,
    pub live_pids: Vec<PidSample>,
    pub ecus: Vec<EcuSnapshot>,
}

impl VehicleSnapshot {
    pub fn total_dtcs(&self) -> usize {
        self.ecus.iter().map(|e| e.dtcs.len()).sum()
    }
}
