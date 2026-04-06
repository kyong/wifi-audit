//! WifiAudit - WiFi connection diagnostic and monitoring library
//!
//! This library provides modules for diagnosing WiFi connection issues
//! including ping monitoring, signal strength measurement, DNS lookup
//! latency, and Nintendo Switch disconnect diagnosis.

pub mod dns;
pub mod ping;
pub mod platform;
pub mod reporter;
pub mod rssi;
pub mod switch;

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Severity level for measurement results
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Ok,
    Warn,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Ok => write!(f, "OK"),
            Severity::Warn => write!(f, "WARN"),
            Severity::Error => write!(f, "ERROR"),
        }
    }
}

/// Type of measurement performed
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MeasurementType {
    Ping,
    Rssi,
    Dns,
    Mtu,
}

impl fmt::Display for MeasurementType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeasurementType::Ping => write!(f, "PING"),
            MeasurementType::Rssi => write!(f, "RSSI"),
            MeasurementType::Dns => write!(f, "DNS"),
            MeasurementType::Mtu => write!(f, "MTU"),
        }
    }
}

/// A single measurement record for CSV logging
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementRecord {
    pub timestamp: DateTime<Local>,
    pub measurement_type: String,
    pub target: String,
    pub value: f64,
    pub unit: String,
    pub severity: String,
    pub detail: String,
}

/// Application-wide configuration
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub duration: u64,
    pub interval: u64,
    pub output_dir: String,
    pub verbose: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            duration: 60,
            interval: 1,
            output_dir: "./logs".to_string(),
            verbose: false,
        }
    }
}

/// RSSI signal quality assessment
pub fn assess_rssi(rssi_dbm: i32) -> Severity {
    if rssi_dbm >= -50 {
        Severity::Ok
    } else if rssi_dbm >= -70 {
        Severity::Warn
    } else {
        Severity::Error
    }
}

/// RTT quality assessment
pub fn assess_rtt(rtt_ms: f64) -> Severity {
    if rtt_ms <= 100.0 {
        Severity::Ok
    } else if rtt_ms <= 300.0 {
        Severity::Warn
    } else {
        Severity::Error
    }
}

/// Packet loss assessment
pub fn assess_packet_loss(loss_percent: f64) -> Severity {
    if loss_percent <= 0.0 {
        Severity::Ok
    } else if loss_percent <= 1.0 {
        Severity::Warn
    } else {
        Severity::Error
    }
}
