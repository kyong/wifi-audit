//! Linux-specific WiFi information retrieval

use super::WifiStatus;
use anyhow::{Context, Result};
use std::process::Command;
use tracing::{debug, warn};

pub async fn get_wifi_status() -> Result<WifiStatus> {
    match get_via_iw() {
        Ok(status) => return Ok(status),
        Err(e) => {
            debug!("iw command failed, trying iwconfig: {}", e);
        }
    }

    match get_via_iwconfig() {
        Ok(status) => Ok(status),
        Err(e) => {
            warn!("iwconfig also failed: {}", e);
            anyhow::bail!("Could not retrieve WiFi information.")
        }
    }
}

fn get_wifi_interface() -> Result<String> {
    let output = Command::new("iw")
        .args(["dev"])
        .output()
        .context("Failed to run 'iw dev'")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Interface") {
            if let Some(iface) = trimmed.split_whitespace().nth(1) {
                return Ok(iface.to_string());
            }
        }
    }
    Ok("wlan0".to_string())
}

fn get_via_iw() -> Result<WifiStatus> {
    let interface = get_wifi_interface()?;
    let output = Command::new("iw")
        .args(["dev", &interface, "link"])
        .output()
        .context("Failed to run iw")?;

    if !output.status.success() {
        anyhow::bail!("iw command failed");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains("Not connected") {
        anyhow::bail!("WiFi is not connected");
    }

    let mut ssid = None;
    let mut rssi = None;
    let mut tx_rate = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("SSID:") {
            ssid = Some(value.trim().to_string());
        } else if let Some(value) = trimmed.strip_prefix("signal:") {
            rssi = value.trim().replace("dBm", "").trim().parse::<i32>().ok();
        } else if let Some(value) = trimmed.strip_prefix("tx bitrate:") {
            tx_rate = value
                .trim()
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok());
        }
    }

    let (noise, channel) = get_survey_info(&interface).unwrap_or((None, None));

    Ok(WifiStatus {
        ssid,
        rssi,
        channel,
        noise,
        tx_rate,
        security: None,
    })
}

fn get_survey_info(interface: &str) -> Result<(Option<i32>, Option<u32>)> {
    let output = Command::new("iw")
        .args(["dev", interface, "info"])
        .output()
        .context("Failed to run iw info")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut channel = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("channel") {
            channel = value
                .trim()
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u32>().ok());
        }
    }

    let survey_output = Command::new("iw")
        .args(["dev", interface, "survey", "dump"])
        .output();

    let noise = if let Ok(out) = survey_output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut in_use = false;
        let mut n = None;
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.contains("[in use]") {
                in_use = true;
            } else if in_use {
                if let Some(value) = trimmed.strip_prefix("noise:") {
                    n = value.trim().replace("dBm", "").trim().parse::<i32>().ok();
                    break;
                }
            }
        }
        n
    } else {
        None
    };

    Ok((noise, channel))
}

fn get_via_iwconfig() -> Result<WifiStatus> {
    let output = Command::new("iwconfig")
        .output()
        .context("Failed to run iwconfig")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut ssid = None;
    let mut rssi = None;
    let mut noise = None;

    for line in stdout.lines() {
        if line.contains("ESSID:") {
            ssid = line
                .split("ESSID:")
                .nth(1)
                .map(|s| s.trim().trim_matches('"').to_string());
        }
        if line.contains("Signal level=") {
            let signal_part = line.split("Signal level=").nth(1).unwrap_or("");
            rssi = signal_part
                .split_whitespace()
                .next()
                .and_then(|v| v.replace("dBm", "").parse::<i32>().ok());
        }
        if line.contains("Noise level=") {
            let noise_part = line.split("Noise level=").nth(1).unwrap_or("");
            noise = noise_part
                .split_whitespace()
                .next()
                .and_then(|v| v.replace("dBm", "").parse::<i32>().ok());
        }
    }

    if ssid.is_none() && rssi.is_none() {
        anyhow::bail!("Could not parse WiFi info from iwconfig");
    }

    Ok(WifiStatus {
        ssid,
        rssi,
        channel: None,
        noise,
        tx_rate: None,
        security: None,
    })
}
