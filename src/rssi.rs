//! WiFi signal strength (RSSI) monitoring module

use crate::{assess_rssi, MeasurementRecord, Severity};
use anyhow::Result;
use chrono::Local;
use colored::Colorize;

#[derive(Debug, Clone)]
pub struct RssiResult {
    pub ssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr: Option<i32>,
    pub channel: Option<u32>,
    pub tx_rate: Option<f64>,
    pub security: Option<String>,
    pub severity: Severity,
}

impl std::fmt::Display for RssiResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ssid = self.ssid.as_deref().unwrap_or("Unknown");
        let rssi = self
            .rssi_dbm
            .map(|v| format!("{} dBm", v))
            .unwrap_or_else(|| "N/A".to_string());
        let quality = match self.severity {
            Severity::Ok => "Good",
            Severity::Warn => "Fair",
            Severity::Error => "Poor",
        };
        write!(f, "SSID: {}, RSSI: {} ({})", ssid, rssi, quality)
    }
}

pub async fn get_rssi() -> Result<RssiResult> {
    let status = crate::platform::get_wifi_status().await?;
    let severity = status.rssi.map(assess_rssi).unwrap_or(Severity::Error);
    let snr = status.snr();

    Ok(RssiResult {
        ssid: status.ssid,
        rssi_dbm: status.rssi,
        noise_dbm: status.noise,
        snr,
        channel: status.channel,
        tx_rate: status.tx_rate,
        security: status.security,
        severity,
    })
}

pub async fn run_rssi_monitor(records: &mut Vec<MeasurementRecord>) -> Result<RssiResult> {
    let result = get_rssi().await?;

    if let Some(rssi) = result.rssi_dbm {
        records.push(MeasurementRecord {
            timestamp: Local::now(),
            measurement_type: "RSSI".to_string(),
            target: result.ssid.clone().unwrap_or_else(|| "unknown".to_string()),
            value: rssi as f64,
            unit: "dBm".to_string(),
            severity: format!("{}", result.severity),
            detail: format!(
                "ch={}, noise={}, snr={}, tx_rate={}",
                result
                    .channel
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".to_string()),
                result
                    .noise_dbm
                    .map(|v| format!("{}dBm", v))
                    .unwrap_or_else(|| "?".to_string()),
                result
                    .snr
                    .map(|v| format!("{}dB", v))
                    .unwrap_or_else(|| "?".to_string()),
                result
                    .tx_rate
                    .map(|v| format!("{}Mbps", v))
                    .unwrap_or_else(|| "?".to_string()),
            ),
        });
    }

    print_rssi_result(&result);
    Ok(result)
}

pub fn print_rssi_result(result: &RssiResult) {
    let ssid = result.ssid.as_deref().unwrap_or("Unknown");
    println!("\n{}", "━━━ WiFi Signal Strength ━━━".bold());
    println!("  Network:  {}", ssid.cyan());

    if let Some(rssi) = result.rssi_dbm {
        let rssi_str = format!("{} dBm", rssi);
        let colored_rssi = match result.severity {
            Severity::Ok => rssi_str.green(),
            Severity::Warn => rssi_str.yellow(),
            Severity::Error => rssi_str.red(),
        };
        let quality = match result.severity {
            Severity::Ok => "Good ✓".green(),
            Severity::Warn => "Fair ⚠".yellow(),
            Severity::Error => "Poor ✗".red(),
        };
        println!("  RSSI:     {}", colored_rssi);
        println!("  Quality:  {}", quality);
        println!("  Signal:   {}", signal_bar(rssi));
    } else {
        println!("  RSSI:     {}", "N/A".red());
    }

    if let Some(noise) = result.noise_dbm {
        println!("  Noise:    {} dBm", noise);
    }
    if let Some(snr) = result.snr {
        let snr_str = format!("{} dB", snr);
        let colored_snr = if snr >= 25 {
            snr_str.green()
        } else if snr >= 15 {
            snr_str.yellow()
        } else {
            snr_str.red()
        };
        println!("  SNR:      {}", colored_snr);
    }
    if let Some(ch) = result.channel {
        println!("  Channel:  {}", ch);
    }
    if let Some(tx) = result.tx_rate {
        println!("  TX Rate:  {} Mbps", tx);
    }
    if let Some(ref sec) = result.security {
        println!("  Security: {}", sec);
    }
    println!();
}

fn signal_bar(rssi: i32) -> String {
    let level = ((rssi + 90) as f64 / 6.0).clamp(0.0, 10.0) as usize;
    let filled = "█".repeat(level);
    let empty = "░".repeat(10 - level);
    let bar = format!("{}{}", filled, empty);
    if level >= 7 {
        bar.green().to_string()
    } else if level >= 4 {
        bar.yellow().to_string()
    } else {
        bar.red().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signal_bar() {
        let bar = signal_bar(-50);
        assert!(!bar.is_empty());
    }
}
