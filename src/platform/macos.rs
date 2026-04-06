//! macOS-specific WiFi information retrieval
//!
//! Uses `system_profiler SPAirPortDataType` to get WiFi information
//! since the `airport` command was deprecated in macOS Sonoma 14.4+.

use super::WifiStatus;
use anyhow::{Context, Result};
use std::process::Command;
use tracing::{debug, warn};

/// Get WiFi status on macOS using system_profiler
pub async fn get_wifi_status() -> Result<WifiStatus> {
    match get_via_system_profiler() {
        Ok(status) => return Ok(status),
        Err(e) => {
            debug!("system_profiler failed, trying wdutil: {}", e);
        }
    }

    match get_via_wdutil() {
        Ok(status) => Ok(status),
        Err(e) => {
            warn!("wdutil also failed: {}", e);
            anyhow::bail!(
                "Could not retrieve WiFi information. \
                 Tried system_profiler and wdutil. \
                 Ensure WiFi is connected."
            )
        }
    }
}

fn get_via_system_profiler() -> Result<WifiStatus> {
    let output = Command::new("system_profiler")
        .arg("SPAirPortDataType")
        .output()
        .context("Failed to run system_profiler")?;

    if !output.status.success() {
        anyhow::bail!("system_profiler exited with status: {}", output.status);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_system_profiler_output(&stdout)
}

fn parse_system_profiler_output(output: &str) -> Result<WifiStatus> {
    let mut ssid = None;
    let mut rssi = None;
    let mut channel = None;
    let mut noise = None;
    let mut tx_rate = None;
    let mut security = None;

    let mut in_current_network = false;
    let mut found_network_name = false;

    for line in output.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with("Current Network Information:") {
            in_current_network = true;
            continue;
        }

        if in_current_network
            && !found_network_name
            && trimmed.ends_with(':')
            && !trimmed.contains("Current")
        {
            ssid = Some(trimmed.trim_end_matches(':').to_string());
            found_network_name = true;
            continue;
        }

        if in_current_network && found_network_name {
            if let Some(value) = trimmed.strip_prefix("Signal / Noise:") {
                let parts: Vec<&str> = value.split('/').collect();
                if let Some(signal_str) = parts.first() {
                    rssi = parse_dbm_value(signal_str);
                }
                if let Some(noise_str) = parts.get(1) {
                    noise = parse_dbm_value(noise_str);
                }
            } else if let Some(value) = trimmed.strip_prefix("Channel:") {
                let ch_str = value.split_whitespace().next().unwrap_or("");
                channel = ch_str.parse().ok();
            } else if let Some(value) = trimmed.strip_prefix("Transmit Rate:") {
                tx_rate = value.trim().parse().ok();
            } else if let Some(value) = trimmed.strip_prefix("Security:") {
                security = Some(value.trim().to_string());
            } else if trimmed.is_empty()
                || (!trimmed.starts_with(' ')
                    && trimmed.ends_with(':')
                    && !trimmed.contains("Signal"))
            {
                if ssid.is_some() {
                    break;
                }
            }
        }
    }

    if ssid.is_none() {
        return parse_system_profiler_alternative(output);
    }

    Ok(WifiStatus {
        ssid,
        rssi,
        channel,
        noise,
        tx_rate,
        security,
    })
}

fn parse_system_profiler_alternative(output: &str) -> Result<WifiStatus> {
    let mut ssid = None;
    let mut rssi = None;
    let mut channel = None;
    let mut noise = None;
    let mut tx_rate = None;
    let mut security = None;

    for line in output.lines() {
        let trimmed = line.trim();

        if let Some(value) = trimmed.strip_prefix("SSID:") {
            ssid = Some(value.trim().to_string());
        } else if trimmed.contains("Signal") && trimmed.contains("Noise") {
            let parts: Vec<&str> = trimmed.split('/').collect();
            if let Some(signal_str) = parts.first() {
                rssi = parse_dbm_value(signal_str);
            }
            if let Some(noise_str) = parts.get(1) {
                noise = parse_dbm_value(noise_str);
            }
        } else if let Some(value) = trimmed.strip_prefix("Channel:") {
            let ch_str = value.split_whitespace().next().unwrap_or("");
            channel = ch_str.parse().ok();
        } else if let Some(value) = trimmed.strip_prefix("Transmit Rate:") {
            tx_rate = value.trim().parse().ok();
        } else if let Some(value) = trimmed.strip_prefix("Security:") {
            security = Some(value.trim().to_string());
        }
    }

    if ssid.is_none() && rssi.is_none() {
        anyhow::bail!("Could not parse WiFi information from system_profiler output");
    }

    Ok(WifiStatus {
        ssid,
        rssi,
        channel,
        noise,
        tx_rate,
        security,
    })
}

fn parse_dbm_value(s: &str) -> Option<i32> {
    s.trim().replace("dBm", "").trim().parse::<i32>().ok()
}

fn get_via_wdutil() -> Result<WifiStatus> {
    let output = Command::new("sudo")
        .args(["-n", "wdutil", "info"])
        .output()
        .context("Failed to run wdutil")?;

    if !output.status.success() {
        anyhow::bail!("wdutil requires sudo privileges.");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_wdutil_output(&stdout)
}

fn parse_wdutil_output(output: &str) -> Result<WifiStatus> {
    let mut ssid = None;
    let mut rssi = None;
    let mut channel = None;
    let mut noise = None;

    for line in output.lines() {
        let trimmed = line.trim();

        if let Some(value) = trimmed.strip_prefix("SSID") {
            let v = value.trim().trim_start_matches(':').trim();
            if !v.is_empty() {
                ssid = Some(v.to_string());
            }
        } else if let Some(value) = trimmed.strip_prefix("RSSI") {
            rssi = parse_dbm_value(value.trim_start_matches(':'));
        } else if let Some(value) = trimmed.strip_prefix("Noise") {
            noise = parse_dbm_value(value.trim_start_matches(':'));
        } else if let Some(value) = trimmed.strip_prefix("Channel") {
            let ch_str = value
                .trim()
                .trim_start_matches(':')
                .split_whitespace()
                .next()
                .unwrap_or("");
            channel = ch_str.parse().ok();
        }
    }

    Ok(WifiStatus {
        ssid,
        rssi,
        channel,
        noise,
        tx_rate: None,
        security: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dbm_value() {
        assert_eq!(parse_dbm_value(" -55 dBm"), Some(-55));
        assert_eq!(parse_dbm_value("-88 dBm"), Some(-88));
        assert_eq!(parse_dbm_value("  -70  "), Some(-70));
        assert_eq!(parse_dbm_value("invalid"), None);
    }

    #[test]
    fn test_parse_system_profiler_output() {
        let sample = r#"
Wi-Fi:

      Interfaces:
        en0:
          Status: Connected
          Current Network Information:
            MyHomeWiFi:
              PHY Mode: 802.11ax
              Channel: 36 (5GHz, 80MHz)
              Country Code: JP
              Security: WPA2/WPA3 Personal
              Signal / Noise: -55 dBm / -88 dBm
              Transmit Rate: 867
"#;
        let result = parse_system_profiler_output(sample).unwrap();
        assert_eq!(result.ssid, Some("MyHomeWiFi".to_string()));
        assert_eq!(result.rssi, Some(-55));
        assert_eq!(result.noise, Some(-88));
        assert_eq!(result.channel, Some(36));
    }
}
