//! Platform abstraction layer for OS-dependent operations

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

use anyhow::Result;

/// WiFi network information collected from the OS
#[derive(Debug, Clone)]
pub struct WifiStatus {
    pub ssid: Option<String>,
    pub rssi: Option<i32>,
    pub channel: Option<u32>,
    pub noise: Option<i32>,
    pub tx_rate: Option<f64>,
    pub security: Option<String>,
}

impl WifiStatus {
    pub fn snr(&self) -> Option<i32> {
        match (self.rssi, self.noise) {
            (Some(rssi), Some(noise)) => Some(rssi - noise),
            _ => None,
        }
    }
}

/// Get the current WiFi status from the OS
pub async fn get_wifi_status() -> Result<WifiStatus> {
    #[cfg(target_os = "macos")]
    {
        macos::get_wifi_status().await
    }

    #[cfg(target_os = "linux")]
    {
        linux::get_wifi_status().await
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        anyhow::bail!("WiFi status retrieval is not supported on this platform")
    }
}

/// Get the default gateway IP address
pub async fn get_default_gateway() -> Result<std::net::IpAddr> {
    let gateway = default_net::get_default_gateway()
        .map_err(|e| anyhow::anyhow!("Failed to get default gateway: {}", e))?;
    Ok(gateway.ip_addr)
}
