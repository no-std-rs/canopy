//! Session diffing across two `VehicleSnapshot` captures (new/cleared/persisting DTCs).

use alloc::{string::String, vec::Vec};
use canopy_proto::UdsDtc;

use crate::snapshot::VehicleSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDiff {
    pub new_dtcs: Vec<(String, UdsDtc)>,
    pub resolved_dtcs: Vec<(String, UdsDtc)>,
    pub persistent_dtcs: Vec<(String, UdsDtc)>,
}

/// Compare `before` and `after` vehicle captures to track fault progression over time.
pub fn diff_snapshots(before: &VehicleSnapshot, after: &VehicleSnapshot) -> SessionDiff {
    let mut before_list: Vec<(String, UdsDtc)> = Vec::new();
    for ecu in &before.ecus {
        for &d in &ecu.dtcs {
            before_list.push((ecu.name.clone(), d));
        }
    }
    let mut after_list: Vec<(String, UdsDtc)> = Vec::new();
    for ecu in &after.ecus {
        for &d in &ecu.dtcs {
            after_list.push((ecu.name.clone(), d));
        }
    }

    let mut new_dtcs = Vec::new();
    let mut persistent_dtcs = Vec::new();
    for item in &after_list {
        if before_list.iter().any(|b| {
            b.0 == item.0 && b.1.base == item.1.base && b.1.failure_type == item.1.failure_type
        }) {
            persistent_dtcs.push(item.clone());
        } else {
            new_dtcs.push(item.clone());
        }
    }

    let mut resolved_dtcs = Vec::new();
    for item in &before_list {
        if !after_list.iter().any(|a| {
            a.0 == item.0 && a.1.base == item.1.base && a.1.failure_type == item.1.failure_type
        }) {
            resolved_dtcs.push(item.clone());
        }
    }

    SessionDiff {
        new_dtcs,
        resolved_dtcs,
        persistent_dtcs,
    }
}
