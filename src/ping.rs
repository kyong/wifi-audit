//! Ping monitoring module

use crate::{assess_packet_loss, assess_rtt, MeasurementRecord, Severity};
use anyhow::{Context, Result};
use chrono::Local;
use colored::Colorize;
use std::net::IpAddr;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;
use surge_ping::{Client, Config, PingIdentifier, PingSequence};
use tokio::time::{interval, timeout};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct PingConfig {
    pub targets: Vec<String>,
    pub count: u32,
    pub timeout: Duration,
    pub interval: Duration,
    pub duration: Duration,
}

impl Default for PingConfig {
    fn default() -> Self {
        Self {
            targets: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            count: 4,
            timeout: Duration::from_secs(5),
            interval: Duration::from_secs(1),
            duration: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub target: String,
    pub rtt_ms: Option<f64>,
    pub success: bool,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
pub struct PingStats {
    pub target: String,
    pub sent: u32,
    pub received: u32,
    pub packet_loss_percent: f64,
    pub rtt_min: f64,
    pub rtt_max: f64,
    pub rtt_avg: f64,
    pub jitter: f64,
    pub severity: Severity,
}

impl std::fmt::Display for PingStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: sent={}, recv={}, loss={:.1}%, rtt min/avg/max={:.1}/{:.1}/{:.1}ms, jitter={:.1}ms",
            self.target, self.sent, self.received, self.packet_loss_percent,
            self.rtt_min, self.rtt_avg, self.rtt_max, self.jitter
        )
    }
}

pub fn switch_targets() -> Vec<String> {
    vec![
        "eshop.nintendo.net".to_string(),
        "ctest.cdn.nintendo.net".to_string(),
        "8.8.8.8".to_string(),
        "1.1.1.1".to_string(),
    ]
}

async fn ping_raw(
    client: &Client,
    target: IpAddr,
    seq: u16,
    ping_timeout: Duration,
) -> Result<PingResult> {
    let payload = [0u8; 56];
    let mut pinger = client.pinger(target, PingIdentifier(rand_id())).await;
    pinger.timeout(ping_timeout);

    match pinger.ping(PingSequence(seq), &payload).await {
        Ok((_reply, dur)) => {
            let rtt_ms = dur.as_secs_f64() * 1000.0;
            let severity = assess_rtt(rtt_ms);
            Ok(PingResult {
                target: target.to_string(),
                rtt_ms: Some(rtt_ms),
                success: true,
                severity,
            })
        }
        Err(e) => {
            debug!("Ping to {} failed: {}", target, e);
            Ok(PingResult {
                target: target.to_string(),
                rtt_ms: None,
                success: false,
                severity: Severity::Error,
            })
        }
    }
}

fn ping_fallback(target: &str, count: u32, ping_timeout: Duration) -> Result<PingStats> {
    let timeout_secs = ping_timeout.as_secs().max(1);

    #[cfg(target_os = "macos")]
    let output = StdCommand::new("ping")
        .args([
            "-c",
            &count.to_string(),
            "-W",
            &(timeout_secs * 1000).to_string(),
            target,
        ])
        .output()
        .context("Failed to execute ping command")?;

    #[cfg(target_os = "linux")]
    let output = StdCommand::new("ping")
        .args([
            "-c",
            &count.to_string(),
            "-W",
            &timeout_secs.to_string(),
            target,
        ])
        .output()
        .context("Failed to execute ping command")?;

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let output = StdCommand::new("ping")
        .args(["-c", &count.to_string(), target])
        .output()
        .context("Failed to execute ping command")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ping_output(target, &stdout, count)
}

fn parse_ping_output(target: &str, output: &str, sent: u32) -> Result<PingStats> {
    let mut received = 0u32;
    let mut rtts = Vec::new();

    for line in output.lines() {
        if line.contains("bytes from") && line.contains("time=") {
            received += 1;
            if let Some(time_str) = line.split("time=").nth(1) {
                if let Some(ms_str) = time_str.split_whitespace().next() {
                    if let Ok(rtt) = ms_str.parse::<f64>() {
                        rtts.push(rtt);
                    }
                }
            }
        }
    }

    let packet_loss_percent = if sent > 0 {
        ((sent - received) as f64 / sent as f64) * 100.0
    } else {
        100.0
    };

    let (rtt_min, rtt_max, rtt_avg, jitter) = if rtts.is_empty() {
        (0.0, 0.0, 0.0, 0.0)
    } else {
        calculate_stats(&rtts)
    };

    let severity = worst_severity(assess_rtt(rtt_avg), assess_packet_loss(packet_loss_percent));

    Ok(PingStats {
        target: target.to_string(),
        sent,
        received,
        packet_loss_percent,
        rtt_min,
        rtt_max,
        rtt_avg,
        jitter,
        severity,
    })
}

fn calculate_stats(rtts: &[f64]) -> (f64, f64, f64, f64) {
    let min = rtts.iter().cloned().fold(f64::MAX, f64::min);
    let max = rtts.iter().cloned().fold(f64::MIN, f64::max);
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let jitter = if rtts.len() > 1 {
        let diffs: Vec<f64> = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        diffs.iter().sum::<f64>() / diffs.len() as f64
    } else {
        0.0
    };
    (min, max, avg, jitter)
}

pub async fn run_ping_monitor(
    config: &PingConfig,
    records: &mut Vec<MeasurementRecord>,
) -> Result<Vec<PingStats>> {
    let mut resolved_targets: Vec<(String, IpAddr)> = Vec::new();
    for target in &config.targets {
        match resolve_target(target).await {
            Ok(ip) => resolved_targets.push((target.clone(), ip)),
            Err(e) => {
                warn!("Could not resolve {}: {}", target, e);
                records.push(MeasurementRecord {
                    timestamp: Local::now(),
                    measurement_type: "PING".to_string(),
                    target: target.clone(),
                    value: 0.0,
                    unit: "ms".to_string(),
                    severity: "ERROR".to_string(),
                    detail: format!("DNS resolution failed: {}", e),
                });
            }
        }
    }

    match try_raw_ping(&resolved_targets, config, records).await {
        Ok(stats) => Ok(stats),
        Err(e) => {
            info!(
                "Raw socket ping unavailable ({}), using OS ping command fallback",
                e
            );
            fallback_ping(&config.targets, config, records)
        }
    }
}

async fn try_raw_ping(
    targets: &[(String, IpAddr)],
    config: &PingConfig,
    records: &mut Vec<MeasurementRecord>,
) -> Result<Vec<PingStats>> {
    let client_config = Config::default();
    let client = Arc::new(Client::new(&client_config)?);

    let mut all_stats = Vec::new();
    let total_rounds = (config.duration.as_secs() / config.interval.as_secs().max(1)).max(1) as u32;
    let mut tick = interval(config.interval);

    let mut target_rtts: Vec<Vec<f64>> = vec![Vec::new(); targets.len()];
    let mut target_sent: Vec<u32> = vec![0; targets.len()];
    let mut target_received: Vec<u32> = vec![0; targets.len()];

    for round in 0..total_rounds {
        tick.tick().await;

        for (i, (name, ip)) in targets.iter().enumerate() {
            target_sent[i] += 1;

            match timeout(
                config.timeout,
                ping_raw(&client, *ip, round as u16, config.timeout),
            )
            .await
            {
                Ok(Ok(result)) => {
                    if result.success {
                        target_received[i] += 1;
                        if let Some(rtt) = result.rtt_ms {
                            target_rtts[i].push(rtt);
                            let severity = assess_rtt(rtt);
                            let detail = if severity == Severity::Ok {
                                String::new()
                            } else {
                                format!("High RTT: {:.1}ms", rtt)
                            };
                            records.push(MeasurementRecord {
                                timestamp: Local::now(),
                                measurement_type: "PING".to_string(),
                                target: name.clone(),
                                value: rtt,
                                unit: "ms".to_string(),
                                severity: format!("{}", severity),
                                detail,
                            });
                            print_ping_result(name, rtt, severity);
                        }
                    } else {
                        records.push(MeasurementRecord {
                            timestamp: Local::now(),
                            measurement_type: "PING".to_string(),
                            target: name.clone(),
                            value: 0.0,
                            unit: "ms".to_string(),
                            severity: "ERROR".to_string(),
                            detail: "Ping timeout".to_string(),
                        });
                        print_ping_timeout(name);
                    }
                }
                Ok(Err(e)) => {
                    debug!("Ping error for {}: {}", name, e);
                    records.push(MeasurementRecord {
                        timestamp: Local::now(),
                        measurement_type: "PING".to_string(),
                        target: name.clone(),
                        value: 0.0,
                        unit: "ms".to_string(),
                        severity: "ERROR".to_string(),
                        detail: format!("Ping error: {}", e),
                    });
                    print_ping_timeout(name);
                }
                Err(_) => {
                    records.push(MeasurementRecord {
                        timestamp: Local::now(),
                        measurement_type: "PING".to_string(),
                        target: name.clone(),
                        value: 0.0,
                        unit: "ms".to_string(),
                        severity: "ERROR".to_string(),
                        detail: "Ping timeout".to_string(),
                    });
                    print_ping_timeout(name);
                }
            }
        }
    }

    for (i, (name, _)) in targets.iter().enumerate() {
        let (rtt_min, rtt_max, rtt_avg, jitter) = if target_rtts[i].is_empty() {
            (0.0, 0.0, 0.0, 0.0)
        } else {
            calculate_stats(&target_rtts[i])
        };
        let packet_loss = if target_sent[i] > 0 {
            ((target_sent[i] - target_received[i]) as f64 / target_sent[i] as f64) * 100.0
        } else {
            100.0
        };
        let severity = worst_severity(assess_rtt(rtt_avg), assess_packet_loss(packet_loss));
        all_stats.push(PingStats {
            target: name.clone(),
            sent: target_sent[i],
            received: target_received[i],
            packet_loss_percent: packet_loss,
            rtt_min,
            rtt_max,
            rtt_avg,
            jitter,
            severity,
        });
    }

    Ok(all_stats)
}

fn fallback_ping(
    targets: &[String],
    config: &PingConfig,
    records: &mut Vec<MeasurementRecord>,
) -> Result<Vec<PingStats>> {
    let mut all_stats = Vec::new();
    for target in targets {
        let count = (config.duration.as_secs() / config.interval.as_secs().max(1)).max(1) as u32;
        match ping_fallback(target, count, config.timeout) {
            Ok(stats) => {
                records.push(MeasurementRecord {
                    timestamp: Local::now(),
                    measurement_type: "PING".to_string(),
                    target: target.clone(),
                    value: stats.rtt_avg,
                    unit: "ms".to_string(),
                    severity: format!("{}", stats.severity),
                    detail: format!(
                        "loss={:.1}%, jitter={:.1}ms (fallback mode)",
                        stats.packet_loss_percent, stats.jitter
                    ),
                });
                println!(
                    "  {} {} (avg={:.1}ms, loss={:.1}%, jitter={:.1}ms) [fallback]",
                    format_severity_icon(stats.severity),
                    target,
                    stats.rtt_avg,
                    stats.packet_loss_percent,
                    stats.jitter
                );
                all_stats.push(stats);
            }
            Err(e) => {
                warn!("Ping fallback failed for {}: {}", target, e);
                records.push(MeasurementRecord {
                    timestamp: Local::now(),
                    measurement_type: "PING".to_string(),
                    target: target.clone(),
                    value: 0.0,
                    unit: "ms".to_string(),
                    severity: "ERROR".to_string(),
                    detail: format!("Ping failed: {}", e),
                });
            }
        }
    }
    Ok(all_stats)
}

async fn resolve_target(target: &str) -> Result<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host(format!("{}:0", target))
        .await
        .context(format!("Failed to resolve {}", target))?;
    if let Some(addr) = addrs.next() {
        return Ok(addr.ip());
    }
    anyhow::bail!("No addresses found for {}", target)
}

fn print_ping_result(target: &str, rtt_ms: f64, severity: Severity) {
    let icon = format_severity_icon(severity);
    let rtt_str = format!("{:.1}ms", rtt_ms);
    let colored_rtt = match severity {
        Severity::Ok => rtt_str.green(),
        Severity::Warn => rtt_str.yellow(),
        Severity::Error => rtt_str.red(),
    };
    println!("  {} {} RTT: {}", icon, target, colored_rtt);
}

fn print_ping_timeout(target: &str) {
    println!("  {} {} {}", "✗".red(), target, "TIMEOUT".red());
}

fn format_severity_icon(severity: Severity) -> colored::ColoredString {
    match severity {
        Severity::Ok => "✓".green(),
        Severity::Warn => "⚠".yellow(),
        Severity::Error => "✗".red(),
    }
}

fn worst_severity(a: Severity, b: Severity) -> Severity {
    match (a, b) {
        (Severity::Error, _) | (_, Severity::Error) => Severity::Error,
        (Severity::Warn, _) | (_, Severity::Warn) => Severity::Warn,
        _ => Severity::Ok,
    }
}

fn rand_id() -> u16 {
    use std::time::SystemTime;
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    (t.subsec_nanos() & 0xFFFF) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_stats() {
        let rtts = vec![10.0, 20.0, 30.0, 40.0];
        let (min, max, avg, jitter) = calculate_stats(&rtts);
        assert!((min - 10.0).abs() < f64::EPSILON);
        assert!((max - 40.0).abs() < f64::EPSILON);
        assert!((avg - 25.0).abs() < f64::EPSILON);
        assert!((jitter - 10.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_parse_ping_output() {
        let output = "64 bytes from 8.8.8.8: icmp_seq=0 ttl=117 time=4.123 ms\n\
                       64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=5.456 ms\n\
                       64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=3.789 ms\n";
        let stats = parse_ping_output("8.8.8.8", output, 3).unwrap();
        assert_eq!(stats.sent, 3);
        assert_eq!(stats.received, 3);
        assert!(stats.rtt_avg > 0.0);
    }

    #[test]
    fn test_worst_severity() {
        assert_eq!(worst_severity(Severity::Ok, Severity::Ok), Severity::Ok);
        assert_eq!(worst_severity(Severity::Ok, Severity::Warn), Severity::Warn);
        assert_eq!(
            worst_severity(Severity::Warn, Severity::Error),
            Severity::Error
        );
    }
}
