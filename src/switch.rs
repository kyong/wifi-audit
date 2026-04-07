//! Nintendo Switch disconnect diagnosis mode
//!
//! Performs intensive diagnostics focused on common causes of
//! Nintendo Switch disconnections, including ping stability,
//! packet loss spikes, RSSI drops, DNS failures, and MTU issues.
//!
//! Includes network path analysis to identify the root cause
//! component (WiFi AP, Router, ISP, DNS configuration).

use crate::dns::{self, DnsConfig, DnsResult, DnsServer};
use crate::ping::{self, PingConfig, PingStats};
use crate::rssi::{self, RssiResult};
use crate::{MeasurementRecord, Severity};
use anyhow::Result;
use chrono::Local;
use colored::Colorize;

use std::process::Command;
use std::time::Duration;
use tracing::debug;

/// Switch diagnostic configuration
#[derive(Debug, Clone)]
pub struct SwitchConfig {
    /// Total diagnostic duration in seconds
    pub duration: u64,
    /// Ping interval in seconds
    pub interval: u64,
}

impl Default for SwitchConfig {
    fn default() -> Self {
        Self {
            duration: 30,
            interval: 1,
        }
    }
}

// ─── Root Cause Analysis Types ───────────────────────────────────────────────

/// Identified root cause of network problems
#[derive(Debug, Clone)]
pub struct RootCauseAnalysis {
    /// Primary suspect component
    pub primary_suspect: NetworkComponent,
    /// Confidence level (0.0 - 1.0)
    pub confidence: f64,
    /// All component health assessments
    pub components: Vec<ComponentHealth>,
    /// Specific actionable recommendations
    pub action_items: Vec<ActionItem>,
}

/// A network component that could be the source of problems
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkComponent {
    /// WiFi access point / antenna / signal path
    WifiAp,
    /// Router (NAT, firewall, DHCP, packet forwarding)
    Router,
    /// ISP / upstream connection
    Isp,
    /// DNS configuration
    DnsConfig,
    /// Client device (Switch itself)
    ClientDevice,
    /// No significant problem found
    None,
}

impl std::fmt::Display for NetworkComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkComponent::WifiAp => write!(f, "WiFi Access Point (AP)"),
            NetworkComponent::Router => write!(f, "Router"),
            NetworkComponent::Isp => write!(f, "ISP / Internet Connection"),
            NetworkComponent::DnsConfig => write!(f, "DNS Configuration"),
            NetworkComponent::ClientDevice => write!(f, "Client Device"),
            NetworkComponent::None => write!(f, "No Issue Detected"),
        }
    }
}

/// Health assessment for a single network component
#[derive(Debug, Clone)]
pub struct ComponentHealth {
    pub component: NetworkComponent,
    /// Health score: 0 = healthy, 100 = broken
    pub severity_score: u32,
    pub status: ComponentStatus,
    pub evidence: Vec<String>,
}

/// Component status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentStatus {
    Healthy,
    Degraded,
    Failing,
    Unknown,
}

impl std::fmt::Display for ComponentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComponentStatus::Healthy => write!(f, "Healthy"),
            ComponentStatus::Degraded => write!(f, "Degraded"),
            ComponentStatus::Failing => write!(f, "Failing"),
            ComponentStatus::Unknown => write!(f, "Unknown"),
        }
    }
}

/// A concrete action the user should take
#[derive(Debug, Clone)]
pub struct ActionItem {
    pub priority: ActionPriority,
    pub component: NetworkComponent,
    pub action: String,
    pub reason: String,
}

/// Priority of an action item
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionPriority {
    /// Should be done immediately
    Critical,
    /// Should be done soon
    High,
    /// Nice to have
    Medium,
    /// Optional optimization
    Low,
}

impl std::fmt::Display for ActionPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionPriority::Critical => write!(f, "CRITICAL"),
            ActionPriority::High => write!(f, "HIGH"),
            ActionPriority::Medium => write!(f, "MEDIUM"),
            ActionPriority::Low => write!(f, "LOW"),
        }
    }
}

// ─── Network Path Analysis Types ─────────────────────────────────────────────

/// Result of comparing gateway vs external ping
#[derive(Debug, Clone)]
struct PathAnalysis {
    /// Ping stats to the gateway (local network hop)
    gateway_stats: Option<PingStats>,
    /// Ping stats to external targets (through ISP)
    external_stats: Vec<PingStats>,
    /// Detected gateway IP
    #[allow(dead_code)]
    gateway_ip: Option<std::net::IpAddr>,
}

// ─── Existing Types ──────────────────────────────────────────────────────────

/// Disconnect risk score breakdown
#[derive(Debug, Clone)]
pub struct RiskScore {
    /// Overall score (0-100)
    pub total: u32,
    /// Ping instability component (0-30)
    pub ping_score: u32,
    /// RSSI weakness component (0-25)
    pub rssi_score: u32,
    /// DNS failure component (0-20)
    pub dns_score: u32,
    /// Jitter component (0-15)
    pub jitter_score: u32,
    /// Consistency penalty (0-10)
    pub consistency_score: u32,
    /// MTU problem component (0-10 bonus penalty)
    pub mtu_score: u32,
    /// Risk level description
    pub level: RiskLevel,
    /// Recommendations
    pub recommendations: Vec<String>,
    /// Root cause analysis
    pub root_cause: RootCauseAnalysis,
}

/// Risk level categories
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Stable,
    SlightlyUnstable,
    Unstable,
    VeryUnstable,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskLevel::Stable => write!(f, "Stable (Low disconnect risk)"),
            RiskLevel::SlightlyUnstable => write!(f, "Slightly Unstable (Improvement recommended)"),
            RiskLevel::Unstable => write!(f, "Unstable (High disconnect probability)"),
            RiskLevel::VeryUnstable => write!(f, "Very Unstable (Disconnect almost certain)"),
        }
    }
}

/// MTU test result
#[derive(Debug, Clone)]
pub struct MtuResult {
    pub target: String,
    pub max_mtu: u32,
    pub severity: Severity,
    pub detail: String,
}

// ─── Main Diagnosis Logic ────────────────────────────────────────────────────

/// Run the Nintendo Switch disconnect diagnosis
pub async fn run_switch_diagnosis(
    config: &SwitchConfig,
    records: &mut Vec<MeasurementRecord>,
) -> Result<RiskScore> {
    println!(
        "\n{}",
        "╔══════════════════════════════════════════════╗".cyan()
    );
    println!(
        "{}",
        "║   Nintendo Switch Disconnect Diagnosis Mode  ║".cyan()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════════╝".cyan()
    );
    println!();
    println!(
        "  Duration: {}s | Interval: {}s",
        config.duration, config.interval
    );
    println!("  Testing Nintendo servers, DNS, WiFi signal, MTU, and network path...");
    println!();

    // 1. RSSI check
    println!("{}", "▶ Step 1/5: WiFi Signal Strength".bold());
    let rssi_result = rssi::run_rssi_monitor(records).await.ok();

    // 2. Network Path Analysis (gateway vs external)
    println!(
        "{}",
        "▶ Step 2/5: Network Path Analysis (Gateway vs External)".bold()
    );
    let path_analysis = run_path_analysis(config, records).await;

    // 3. Ping monitoring to Nintendo servers
    println!("{}", "▶ Step 3/5: Ping Stability (Nintendo Servers)".bold());
    let ping_config = PingConfig {
        targets: ping::switch_targets(),
        count: 1,
        timeout: Duration::from_secs(5),
        interval: Duration::from_secs(config.interval),
        duration: Duration::from_secs(config.duration),
    };
    let ping_stats = ping::run_ping_monitor(&ping_config, records).await?;

    // 4. DNS resolution check
    println!("{}", "▶ Step 4/5: DNS Resolution".bold());
    let mut dns_config = DnsConfig {
        servers: vec![
            DnsServer {
                name: "Google DNS".to_string(),
                addr: "8.8.8.8".parse().unwrap(),
            },
            DnsServer {
                name: "Cloudflare DNS".to_string(),
                addr: "1.1.1.1".parse().unwrap(),
            },
        ],
        domains: dns::game_console_domains(),
        timeout: Duration::from_secs(5),
    };
    dns::add_gateway_dns(&mut dns_config).await;
    let dns_results = dns::run_dns_benchmark(&dns_config, records).await?;

    // 5. MTU Path Discovery test
    println!("{}", "▶ Step 5/5: MTU Path Discovery".bold());
    let mtu_results = run_mtu_test(records).await;

    // Perform root cause analysis
    let root_cause = analyze_root_cause(
        &path_analysis,
        &ping_stats,
        rssi_result.as_ref(),
        &dns_results,
        &mtu_results,
    );

    // Calculate risk score (includes root cause)
    let risk = calculate_risk_score(
        &ping_stats,
        rssi_result.as_ref(),
        &dns_results,
        &mtu_results,
        root_cause,
    );

    // Print diagnosis report
    print_diagnosis_report(&risk);

    Ok(risk)
}

// ─── Network Path Analysis ───────────────────────────────────────────────────

/// Run network path analysis: ping gateway separately from external targets
async fn run_path_analysis(
    config: &SwitchConfig,
    records: &mut Vec<MeasurementRecord>,
) -> PathAnalysis {
    println!();

    // Detect gateway
    let gateway_ip = match crate::platform::get_default_gateway().await {
        Ok(ip) => {
            println!("  Gateway detected: {}", ip.to_string().cyan());
            Some(ip)
        }
        Err(e) => {
            println!("  {} Could not detect gateway: {}", "⚠".yellow(), e);
            None
        }
    };

    // Ping gateway
    let gateway_stats = if let Some(gw) = gateway_ip {
        println!("  Pinging gateway...");
        let gw_config = PingConfig {
            targets: vec![gw.to_string()],
            count: 1,
            timeout: Duration::from_secs(2),
            interval: Duration::from_secs(config.interval),
            duration: Duration::from_secs(config.duration.min(15)), // shorter for gateway
        };
        let mut gw_records = Vec::new();
        match ping::run_ping_monitor(&gw_config, &mut gw_records).await {
            Ok(stats) => {
                // Copy records with a special tag
                for mut r in gw_records {
                    r.detail = format!("[GATEWAY] {}", r.detail);
                    records.push(r);
                }
                stats.into_iter().next()
            }
            Err(e) => {
                debug!("Gateway ping failed: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Ping external reference (separate from Nintendo servers)
    println!("  Pinging external references...");
    let ext_config = PingConfig {
        targets: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
        count: 1,
        timeout: Duration::from_secs(5),
        interval: Duration::from_secs(config.interval),
        duration: Duration::from_secs(config.duration.min(15)),
    };
    let mut ext_records = Vec::new();
    let external_stats = match ping::run_ping_monitor(&ext_config, &mut ext_records).await {
        Ok(stats) => {
            for mut r in ext_records {
                r.detail = format!("[EXTERNAL] {}", r.detail);
                records.push(r);
            }
            stats
        }
        Err(e) => {
            debug!("External ping failed: {}", e);
            Vec::new()
        }
    };

    // Print comparison
    print_path_comparison(&gateway_stats, &external_stats);

    PathAnalysis {
        gateway_stats,
        external_stats,
        gateway_ip,
    }
}

/// Print the gateway vs external comparison
fn print_path_comparison(gateway: &Option<PingStats>, external: &[PingStats]) {
    println!("\n  {}", "Network Path Comparison:".bold());

    // Gateway
    if let Some(gw) = gateway {
        let icon = severity_icon(gw.severity);
        println!(
            "    {} Gateway ({})  RTT: {:.1}ms  Loss: {:.1}%  Jitter: {:.1}ms",
            icon, gw.target, gw.rtt_avg, gw.packet_loss_percent, gw.jitter
        );
    } else {
        println!(
            "    {} Gateway: {}",
            "?".dimmed(),
            "Could not test".dimmed()
        );
    }

    // External
    for ext in external {
        let icon = severity_icon(ext.severity);
        println!(
            "    {} External ({})  RTT: {:.1}ms  Loss: {:.1}%  Jitter: {:.1}ms",
            icon, ext.target, ext.rtt_avg, ext.packet_loss_percent, ext.jitter
        );
    }

    // Interpretation
    if let Some(gw) = gateway {
        let ext_loss = if external.is_empty() {
            0.0
        } else {
            external.iter().map(|s| s.packet_loss_percent).sum::<f64>() / external.len() as f64
        };
        let ext_rtt = if external.is_empty() {
            0.0
        } else {
            external.iter().map(|s| s.rtt_avg).sum::<f64>() / external.len() as f64
        };

        println!();
        if gw.packet_loss_percent > 1.0 && ext_loss > 1.0 {
            println!(
                "    {} {}",
                "→".bold(),
                "Packet loss occurs at BOTH gateway and external → WiFi/AP layer is suspect"
                    .yellow()
            );
        } else if gw.packet_loss_percent <= 0.5 && ext_loss > 1.0 {
            println!(
                "    {} {}",
                "→".bold(),
                "Gateway OK but external has packet loss → Router/ISP layer is suspect".yellow()
            );
        } else if gw.packet_loss_percent > 1.0 && ext_loss <= 0.5 {
            println!(
                "    {} {}",
                "→".bold(),
                "Gateway has issues but external is OK → Unusual, gateway may be overloaded"
                    .yellow()
            );
        } else if gw.rtt_avg > 10.0 && ext_rtt > gw.rtt_avg * 3.0 {
            println!(
                "    {} {}",
                "→".bold(),
                "External RTT much higher than gateway → ISP latency is suspect".yellow()
            );
        } else {
            println!(
                "    {} {}",
                "→".bold(),
                "Both gateway and external look healthy".green()
            );
        }
    }

    println!();
}

// ─── Root Cause Analysis ─────────────────────────────────────────────────────

/// Analyze all test results to determine the root cause
fn analyze_root_cause(
    path: &PathAnalysis,
    ping_stats: &[PingStats],
    rssi: Option<&RssiResult>,
    dns_results: &[DnsResult],
    mtu_results: &[MtuResult],
) -> RootCauseAnalysis {
    let mut components = Vec::new();
    let mut action_items = Vec::new();

    // ── 1. WiFi AP Assessment ─────────────────────────────────────────────
    let wifi_health = assess_wifi_component(rssi, path, &mut action_items);
    components.push(wifi_health);

    // ── 2. Router Assessment ──────────────────────────────────────────────
    let router_health = assess_router_component(path, mtu_results, &mut action_items);
    components.push(router_health);

    // ── 3. ISP Assessment ─────────────────────────────────────────────────
    let isp_health = assess_isp_component(path, ping_stats, &mut action_items);
    components.push(isp_health);

    // ── 4. DNS Assessment ─────────────────────────────────────────────────
    let dns_health = assess_dns_component(dns_results, path, &mut action_items);
    components.push(dns_health);

    // ── 5. Client Device Assessment ───────────────────────────────────────
    let client_health = assess_client_component(rssi, &mut action_items);
    components.push(client_health);

    // Determine primary suspect
    let (primary_suspect, confidence) = determine_primary_suspect(&components);

    // Sort action items by priority
    action_items.sort_by(|a, b| a.priority.cmp(&b.priority));

    RootCauseAnalysis {
        primary_suspect,
        confidence,
        components,
        action_items,
    }
}

/// Assess WiFi AP / signal path health
fn assess_wifi_component(
    rssi: Option<&RssiResult>,
    path: &PathAnalysis,
    actions: &mut Vec<ActionItem>,
) -> ComponentHealth {
    let mut score = 0u32;
    let mut evidence = Vec::new();

    // Check RSSI
    if let Some(r) = rssi {
        if let Some(dbm) = r.rssi_dbm {
            if dbm < -80 {
                score += 80;
                evidence.push(format!("Very weak WiFi signal: {} dBm", dbm));
                actions.push(ActionItem {
                    priority: ActionPriority::Critical,
                    component: NetworkComponent::WifiAp,
                    action: "WiFi AP/ルーターの位置を変更する、またはメッシュWiFi/中継器を導入する"
                        .to_string(),
                    reason: format!("WiFi信号が非常に弱い ({} dBm)。-70 dBm 以上が推奨", dbm),
                });
            } else if dbm < -70 {
                score += 50;
                evidence.push(format!("Weak WiFi signal: {} dBm", dbm));
                actions.push(ActionItem {
                    priority: ActionPriority::High,
                    component: NetworkComponent::WifiAp,
                    action: "Switchをルーターに近づけるか、5GHz帯のチャンネルを変更する"
                        .to_string(),
                    reason: format!("WiFi信号がやや弱い ({} dBm)", dbm),
                });
            } else if dbm < -60 {
                score += 20;
                evidence.push(format!("Moderate WiFi signal: {} dBm", dbm));
            } else {
                evidence.push(format!("Good WiFi signal: {} dBm", dbm));
            }
        }

        // Check noise/SNR
        if let Some(snr) = r.snr {
            if snr < 15 {
                score += 30;
                evidence.push(format!("Poor SNR: {} dB (should be >25 dB)", snr));
                actions.push(ActionItem {
                    priority: ActionPriority::High,
                    component: NetworkComponent::WifiAp,
                    action: "WiFiチャンネルを変更する（近隣APとの干渉の可能性）".to_string(),
                    reason: format!("信号対雑音比が低い (SNR: {} dB)。チャンネル干渉の疑い", snr),
                });
            } else if snr < 25 {
                score += 15;
                evidence.push(format!("Fair SNR: {} dB", snr));
            }
        }
    } else {
        score += 10;
        evidence.push("Could not measure WiFi signal".to_string());
    }

    // Check if gateway ping has packet loss (indicates WiFi layer issue)
    if let Some(gw) = &path.gateway_stats {
        if gw.packet_loss_percent > 3.0 {
            score += 40;
            evidence.push(format!(
                "Gateway packet loss: {:.1}% (WiFi layer problem)",
                gw.packet_loss_percent
            ));
        } else if gw.packet_loss_percent > 1.0 {
            score += 20;
            evidence.push(format!(
                "Some gateway packet loss: {:.1}%",
                gw.packet_loss_percent
            ));
        }
        if gw.jitter > 10.0 {
            score += 15;
            evidence.push(format!(
                "High gateway jitter: {:.1}ms (WiFi instability)",
                gw.jitter
            ));
        }
    }

    let status = match score {
        0..=20 => ComponentStatus::Healthy,
        21..=50 => ComponentStatus::Degraded,
        _ => ComponentStatus::Failing,
    };

    ComponentHealth {
        component: NetworkComponent::WifiAp,
        severity_score: score.min(100),
        status,
        evidence,
    }
}

/// Assess router health
fn assess_router_component(
    path: &PathAnalysis,
    mtu_results: &[MtuResult],
    actions: &mut Vec<ActionItem>,
) -> ComponentHealth {
    let mut score = 0u32;
    let mut evidence = Vec::new();

    if let (Some(gw), ext) = (&path.gateway_stats, &path.external_stats) {
        let ext_loss = if ext.is_empty() {
            0.0
        } else {
            ext.iter().map(|s| s.packet_loss_percent).sum::<f64>() / ext.len() as f64
        };
        let ext_rtt = if ext.is_empty() {
            0.0
        } else {
            ext.iter().map(|s| s.rtt_avg).sum::<f64>() / ext.len() as f64
        };

        // Gateway OK but external bad → Router/NAT issue
        if gw.packet_loss_percent <= 0.5 && ext_loss > 3.0 {
            score += 60;
            evidence.push(format!(
                "Gateway OK (loss {:.1}%) but external bad (loss {:.1}%) → Router forwarding issue",
                gw.packet_loss_percent, ext_loss
            ));
            actions.push(ActionItem {
                priority: ActionPriority::Critical,
                component: NetworkComponent::Router,
                action:
                    "ルーターを再起動する。改善しない場合はファームウェアの更新または買い替えを検討"
                        .to_string(),
                reason: "ゲートウェイまでは正常だが、外部への転送でパケロスが発生している"
                    .to_string(),
            });
        }

        // High RTT increase from gateway to external
        if gw.rtt_avg > 0.0 && ext_rtt > gw.rtt_avg * 5.0 && ext_rtt > 50.0 {
            score += 30;
            evidence.push(format!(
                "RTT jump: gateway {:.0}ms → external {:.0}ms",
                gw.rtt_avg, ext_rtt
            ));
        }
    }

    // MTU analysis: detect router degradation vs config issues
    let valid_mtus: Vec<u32> = mtu_results
        .iter()
        .filter(|r| r.max_mtu > 0)
        .map(|r| r.max_mtu)
        .collect();
    let min_mtu = valid_mtus.iter().copied().min().unwrap_or(1500);
    let max_mtu = valid_mtus.iter().copied().max().unwrap_or(1500);

    // Check for inconsistent MTU across targets (sign of router instability)
    if valid_mtus.len() >= 2 && max_mtu > 0 && min_mtu > 0 {
        let mtu_diff = max_mtu - min_mtu;
        if mtu_diff > 200 {
            score += 35;
            evidence.push(format!(
                "Inconsistent MTU across targets ({}–{} bytes, diff {}). Router may be in a degraded state",
                min_mtu, max_mtu, mtu_diff
            ));
            actions.push(ActionItem {
                priority: ActionPriority::High,
                component: NetworkComponent::Router,
                action: "ルーターを再起動する。経路ごとにMTUが大きく異なるのはルーターの一時的な不具合の兆候"
                    .to_string(),
                reason: format!(
                    "経路によってMTUが{}～{}bytesとばらついている（差: {}bytes）。ルーターのパケット処理が不安定",
                    min_mtu, max_mtu, mtu_diff
                ),
            });
        }
    }

    if min_mtu < 1200 && min_mtu > 0 {
        // Abnormally low MTU → likely router hardware degradation, not just PPPoE
        score += 40;
        evidence.push(format!(
            "Abnormally low MTU ({} bytes). Router may need restart or replacement",
            min_mtu
        ));
        actions.push(ActionItem {
            priority: ActionPriority::Critical,
            component: NetworkComponent::Router,
            action: "まずルーターを再起動する。再起動後もMTUが低い場合はルーターの老朽化・故障を疑い、買い替えを検討"
                .to_string(),
            reason: format!(
                "MTUが{}bytesと異常に低い。PPPoE/VPN設定だけでは説明できない値であり、ルーターのハードウェア劣化（メモリリーク、過熱等）で一時的にパケット処理能力が低下している可能性がある",
                min_mtu
            ),
        });
        actions.push(ActionItem {
            priority: ActionPriority::Medium,
            component: NetworkComponent::Router,
            action: format!(
                "再起動で改善しない場合、SwitchのMTUを{}に手動設定する（設定 > インターネット > 詳細設定）",
                min_mtu
            ),
            reason: "ルーター側の問題が解消できない場合の回避策".to_string(),
        });
    } else if min_mtu < 1400 && min_mtu > 0 {
        // Moderately low MTU → likely PPPoE or config issue
        score += 20;
        evidence.push(format!(
            "Low MTU ({} bytes) suggests PPPoE overhead or router configuration",
            min_mtu
        ));
        actions.push(ActionItem {
            priority: ActionPriority::Medium,
            component: NetworkComponent::Router,
            action: "ルーターを再起動する。改善しない場合はPPPoE設定のMSS Clampingを確認"
                .to_string(),
            reason: format!(
                "MTUが{}bytesとやや低い。PPPoE接続では一般的だが、まず再起動で改善するか確認すべき",
                min_mtu
            ),
        });
        actions.push(ActionItem {
            priority: ActionPriority::Low,
            component: NetworkComponent::Router,
            action: format!(
                "SwitchのMTU設定を{}に変更する（設定 > インターネット > 詳細設定）",
                min_mtu
            ),
            reason: format!(
                "MTUが{}byteと低い。Switch側でMTUを合わせることでフラグメンテーションを回避できる",
                min_mtu
            ),
        });
    }

    let status = match score {
        0..=20 => ComponentStatus::Healthy,
        21..=50 => ComponentStatus::Degraded,
        _ => ComponentStatus::Failing,
    };

    ComponentHealth {
        component: NetworkComponent::Router,
        severity_score: score.min(100),
        status,
        evidence,
    }
}

/// Assess ISP / upstream health
fn assess_isp_component(
    path: &PathAnalysis,
    ping_stats: &[PingStats],
    actions: &mut Vec<ActionItem>,
) -> ComponentHealth {
    let mut score = 0u32;
    let mut evidence = Vec::new();

    if let Some(gw) = &path.gateway_stats {
        let ext_loss = if path.external_stats.is_empty() {
            0.0
        } else {
            path.external_stats
                .iter()
                .map(|s| s.packet_loss_percent)
                .sum::<f64>()
                / path.external_stats.len() as f64
        };

        // Gateway OK, external slightly bad, but not as bad as router-level
        // (differentiate from router by checking if ALL external targets are uniformly bad)
        if gw.packet_loss_percent <= 0.5 && ext_loss > 1.0 && ext_loss <= 5.0 {
            // Could be ISP, check if it's uniform
            let loss_values: Vec<f64> = path
                .external_stats
                .iter()
                .map(|s| s.packet_loss_percent)
                .collect();
            let all_similar = if loss_values.len() > 1 {
                let max_diff = loss_values
                    .windows(2)
                    .map(|w| (w[0] - w[1]).abs())
                    .fold(0.0f64, f64::max);
                max_diff < 3.0
            } else {
                true
            };

            if all_similar {
                score += 40;
                evidence.push(format!(
                    "All external targets uniformly affected (loss ~{:.1}%) → ISP link issue",
                    ext_loss
                ));
                actions.push(ActionItem {
                    priority: ActionPriority::High,
                    component: NetworkComponent::Isp,
                    action: "ISPに回線状況を問い合わせる。時間帯による混雑の可能性あり".to_string(),
                    reason: "ゲートウェイは正常だが、全外部ターゲットで均一にパケロスが発生。ISP回線の問題の可能性"
                        .to_string(),
                });
            }
        }

        // Very high external RTT
        let ext_rtt = if path.external_stats.is_empty() {
            0.0
        } else {
            path.external_stats.iter().map(|s| s.rtt_avg).sum::<f64>()
                / path.external_stats.len() as f64
        };

        if gw.rtt_avg < 5.0 && ext_rtt > 100.0 {
            score += 50;
            evidence.push(format!(
                "Gateway fast ({:.0}ms) but external very slow ({:.0}ms) → ISP routing issue",
                gw.rtt_avg, ext_rtt
            ));
            actions.push(ActionItem {
                priority: ActionPriority::High,
                component: NetworkComponent::Isp,
                action: "ISPの障害情報を確認する。改善しない場合はプラン変更や回線の切り替えを検討"
                    .to_string(),
                reason: format!(
                    "ローカルネットワークは高速({:.0}ms)だが、外部接続が遅い({:.0}ms)",
                    gw.rtt_avg, ext_rtt
                ),
            });
        }
    }

    // Check if Nintendo-specific targets are worse than generic external
    let nintendo_stats: Vec<&PingStats> = ping_stats
        .iter()
        .filter(|s| {
            s.target.contains("nintendo")
                || s.target.contains("eshop")
                || s.target.contains("ctest")
        })
        .collect();

    if !nintendo_stats.is_empty() {
        let nintendo_loss: f64 = nintendo_stats
            .iter()
            .map(|s| s.packet_loss_percent)
            .sum::<f64>()
            / nintendo_stats.len() as f64;

        let generic_loss = if path.external_stats.is_empty() {
            0.0
        } else {
            path.external_stats
                .iter()
                .map(|s| s.packet_loss_percent)
                .sum::<f64>()
                / path.external_stats.len() as f64
        };

        if nintendo_loss > generic_loss * 2.0 + 5.0 {
            score += 20;
            evidence.push(format!(
                "Nintendo servers worse ({:.1}% loss) than generic ({:.1}%) → ISP routing to Nintendo",
                nintendo_loss, generic_loss
            ));
        }
    }

    let status = match score {
        0..=20 => ComponentStatus::Healthy,
        21..=50 => ComponentStatus::Degraded,
        _ => ComponentStatus::Failing,
    };

    ComponentHealth {
        component: NetworkComponent::Isp,
        severity_score: score.min(100),
        status,
        evidence,
    }
}

/// Assess DNS configuration health
fn assess_dns_component(
    dns_results: &[DnsResult],
    _path: &PathAnalysis,
    actions: &mut Vec<ActionItem>,
) -> ComponentHealth {
    let mut score = 0u32;
    let mut evidence = Vec::new();

    if dns_results.is_empty() {
        return ComponentHealth {
            component: NetworkComponent::DnsConfig,
            severity_score: 10,
            status: ComponentStatus::Unknown,
            evidence: vec!["No DNS test results".to_string()],
        };
    }

    let total = dns_results.len() as f64;
    let failures = dns_results.iter().filter(|r| !r.success).count() as f64;
    let failure_rate = failures / total * 100.0;

    // Check if failures are gateway-DNS-specific
    let gateway_dns_failures = dns_results
        .iter()
        .filter(|r| !r.success && r.server_name.contains("Gateway"))
        .count();
    let external_dns_failures = dns_results
        .iter()
        .filter(|r| !r.success && !r.server_name.contains("Gateway"))
        .count();
    let gateway_dns_total = dns_results
        .iter()
        .filter(|r| r.server_name.contains("Gateway"))
        .count();
    let _external_dns_total = dns_results
        .iter()
        .filter(|r| !r.server_name.contains("Gateway"))
        .count();

    if gateway_dns_total > 0 && gateway_dns_failures > 0 && external_dns_failures == 0 {
        score += 50;
        evidence.push(
            "Gateway DNS failing but external DNS servers work → Router DNS issue".to_string(),
        );
        actions.push(ActionItem {
            priority: ActionPriority::High,
            component: NetworkComponent::DnsConfig,
            action: "SwitchのDNS設定を手動で 8.8.8.8 / 1.1.1.1 に変更する（ルーターのDNSが不安定）"
                .to_string(),
            reason:
                "ルーターのDNSサーバーが応答に失敗しているが、外部DNS（Google/Cloudflare）は正常"
                    .to_string(),
        });
    } else if external_dns_failures > 0 && gateway_dns_failures == 0 && gateway_dns_total > 0 {
        score += 30;
        evidence
            .push("External DNS failing but gateway DNS works → ISP DNS routing issue".to_string());
    } else if failure_rate > 50.0 {
        score += 70;
        evidence.push(format!(
            "High DNS failure rate: {:.0}% across all servers",
            failure_rate
        ));
        actions.push(ActionItem {
            priority: ActionPriority::Critical,
            component: NetworkComponent::DnsConfig,
            action: "DNSサーバーの設定を確認する。ルーターとSwitchの両方で 8.8.8.8 に変更を推奨"
                .to_string(),
            reason: format!("DNS解決の失敗率が{:.0}%と非常に高い", failure_rate),
        });
    } else if failure_rate > 10.0 {
        score += 35;
        evidence.push(format!("Some DNS failures: {:.0}%", failure_rate));
    }

    // Check DNS response time
    let successful_times: Vec<f64> = dns_results
        .iter()
        .filter_map(|r| r.response_time_ms)
        .collect();
    if !successful_times.is_empty() {
        let avg_time = successful_times.iter().sum::<f64>() / successful_times.len() as f64;
        if avg_time > 200.0 {
            score += 20;
            evidence.push(format!("Slow DNS: {:.0}ms avg response", avg_time));
            actions.push(ActionItem {
                priority: ActionPriority::Medium,
                component: NetworkComponent::DnsConfig,
                action: "より高速なDNSサーバー (1.1.1.1 Cloudflare) への切り替えを検討".to_string(),
                reason: format!("DNS応答に平均{:.0}msかかっている", avg_time),
            });
        }
    }

    let status = match score {
        0..=20 => ComponentStatus::Healthy,
        21..=50 => ComponentStatus::Degraded,
        _ => ComponentStatus::Failing,
    };

    ComponentHealth {
        component: NetworkComponent::DnsConfig,
        severity_score: score.min(100),
        status,
        evidence,
    }
}

/// Assess client device (unlikely to be the cause, but check)
fn assess_client_component(
    rssi: Option<&RssiResult>,
    _actions: &mut Vec<ActionItem>,
) -> ComponentHealth {
    let mut evidence = Vec::new();
    let score = 0u32;

    if let Some(r) = rssi {
        if r.rssi_dbm.is_some() {
            evidence.push("WiFi adapter functioning (RSSI readable)".to_string());
        }
    }

    evidence.push("Client device assessment requires manual testing".to_string());

    ComponentHealth {
        component: NetworkComponent::ClientDevice,
        severity_score: score,
        status: ComponentStatus::Healthy,
        evidence,
    }
}

/// Determine the primary suspect from all component assessments
fn determine_primary_suspect(components: &[ComponentHealth]) -> (NetworkComponent, f64) {
    // Find the component with the highest severity score
    let worst = components
        .iter()
        .max_by_key(|c| c.severity_score)
        .map(|c| (c.component, c.severity_score));

    match worst {
        Some((component, score)) if score > 30 => {
            // Confidence = how much the worst stands out from the average
            let avg: f64 = components
                .iter()
                .map(|c| c.severity_score as f64)
                .sum::<f64>()
                / components.len() as f64;
            let confidence = if avg > 0.0 {
                ((score as f64 - avg) / 100.0 + 0.5).clamp(0.3, 0.95)
            } else {
                0.5
            };
            (component, confidence)
        }
        _ => (NetworkComponent::None, 0.95),
    }
}

// ─── MTU Testing ─────────────────────────────────────────────────────────────

/// Run MTU Path Discovery test
async fn run_mtu_test(records: &mut Vec<MeasurementRecord>) -> Vec<MtuResult> {
    let targets = vec![("8.8.8.8", "Google DNS"), ("1.1.1.1", "Cloudflare DNS")];

    let mut results = Vec::new();

    println!("\n{}", "━━━ MTU Path Discovery ━━━".bold());

    for (target, name) in &targets {
        match discover_mtu(target).await {
            Ok(mtu) => {
                let severity = assess_mtu(mtu);
                let detail = match severity {
                    Severity::Ok => format!("MTU {} bytes - OK for gaming", mtu),
                    Severity::Warn => format!("MTU {} bytes - may cause fragmentation", mtu),
                    Severity::Error => {
                        format!("MTU {} bytes - too small, likely causing issues", mtu)
                    }
                };

                let icon = match severity {
                    Severity::Ok => "✓".green(),
                    Severity::Warn => "⚠".yellow(),
                    Severity::Error => "✗".red(),
                };

                println!("  {} {} ({}): {} bytes", icon, name, target, mtu);

                records.push(MeasurementRecord {
                    timestamp: Local::now(),
                    measurement_type: "MTU".to_string(),
                    target: format!("{} ({})", name, target),
                    value: mtu as f64,
                    unit: "bytes".to_string(),
                    severity: format!("{}", severity),
                    detail: detail.clone(),
                });

                results.push(MtuResult {
                    target: target.to_string(),
                    max_mtu: mtu,
                    severity,
                    detail,
                });
            }
            Err(e) => {
                println!(
                    "  {} {} ({}): {}",
                    "✗".red(),
                    name,
                    target,
                    "Could not determine MTU".red()
                );
                debug!("MTU test failed for {}: {}", target, e);

                records.push(MeasurementRecord {
                    timestamp: Local::now(),
                    measurement_type: "MTU".to_string(),
                    target: format!("{} ({})", name, target),
                    value: 0.0,
                    unit: "bytes".to_string(),
                    severity: "ERROR".to_string(),
                    detail: format!("MTU test failed: {}", e),
                });

                results.push(MtuResult {
                    target: target.to_string(),
                    max_mtu: 0,
                    severity: Severity::Error,
                    detail: format!("MTU test failed: {}", e),
                });
            }
        }
    }

    println!();
    results
}

/// Discover the maximum MTU to a target using binary search with ping
async fn discover_mtu(target: &str) -> Result<u32> {
    let mut low: u32 = 200;
    let mut high: u32 = 1500;
    let mut max_working = low;

    while low <= high {
        let mid = (low + high) / 2;
        // ping packet overhead: 28 bytes (20 IP header + 8 ICMP header)
        let payload_size = mid - 28;

        if test_mtu_size(target, payload_size).await? {
            max_working = mid;
            low = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            high = mid - 1;
        }
    }

    Ok(max_working)
}

/// Test if a specific MTU size works (ping with DF bit)
async fn test_mtu_size(target: &str, payload_size: u32) -> Result<bool> {
    #[cfg(target_os = "macos")]
    let output = Command::new("ping")
        .args([
            "-c",
            "1",
            "-W",
            "2000", // 2 second timeout
            "-D",   // Don't Fragment
            "-s",
            &payload_size.to_string(),
            target,
        ])
        .output()?;

    #[cfg(target_os = "linux")]
    let output = Command::new("ping")
        .args([
            "-c",
            "1",
            "-W",
            "2",
            "-M",
            "do", // Don't Fragment
            "-s",
            &payload_size.to_string(),
            target,
        ])
        .output()?;

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let output = Command::new("ping")
        .args(["-c", "1", "-s", &payload_size.to_string(), target])
        .output()?;

    Ok(output.status.success())
}

/// Assess MTU value
fn assess_mtu(mtu: u32) -> Severity {
    if mtu >= 1400 {
        Severity::Ok
    } else if mtu >= 1200 {
        Severity::Warn
    } else {
        Severity::Error
    }
}

// ─── Risk Score Calculation ──────────────────────────────────────────────────

/// Calculate the disconnect risk score
fn calculate_risk_score(
    ping_stats: &[PingStats],
    rssi_result: Option<&RssiResult>,
    dns_results: &[DnsResult],
    mtu_results: &[MtuResult],
    root_cause: RootCauseAnalysis,
) -> RiskScore {
    let mut recommendations = Vec::new();

    // 1. Ping instability score (0-30)
    let ping_score = calculate_ping_score(ping_stats, &mut recommendations);

    // 2. RSSI weakness score (0-25)
    let rssi_score = calculate_rssi_score(rssi_result, &mut recommendations);

    // 3. DNS failure score (0-20)
    let dns_score = calculate_dns_score(dns_results, &mut recommendations);

    // 4. Jitter score (0-15)
    let jitter_score = calculate_jitter_score(ping_stats, &mut recommendations);

    // 5. Consistency penalty (0-10)
    let consistency_score = calculate_consistency_score(ping_stats);

    // 6. MTU score (0-10)
    let mtu_score = calculate_mtu_score(mtu_results, &mut recommendations);

    let total =
        (ping_score + rssi_score + dns_score + jitter_score + consistency_score + mtu_score)
            .min(100);

    let level = match total {
        0..=20 => RiskLevel::Stable,
        21..=50 => RiskLevel::SlightlyUnstable,
        51..=80 => RiskLevel::Unstable,
        _ => RiskLevel::VeryUnstable,
    };

    if recommendations.is_empty() {
        recommendations.push("Your network connection looks healthy for gaming.".to_string());
    }

    RiskScore {
        total,
        ping_score,
        rssi_score,
        dns_score,
        jitter_score,
        consistency_score,
        mtu_score,
        level,
        recommendations,
        root_cause,
    }
}

fn calculate_ping_score(stats: &[PingStats], recommendations: &mut Vec<String>) -> u32 {
    if stats.is_empty() {
        return 15;
    }

    let mut score = 0u32;

    let avg_loss: f64 =
        stats.iter().map(|s| s.packet_loss_percent).sum::<f64>() / stats.len() as f64;
    if avg_loss > 5.0 {
        score += 30;
        recommendations.push(format!("🔴 High packet loss ({:.1}%).", avg_loss));
    } else if avg_loss > 1.0 {
        score += 20;
        recommendations.push(format!("🟡 Moderate packet loss ({:.1}%).", avg_loss));
    } else if avg_loss > 0.0 {
        score += 10;
    }

    let avg_rtt: f64 = stats.iter().map(|s| s.rtt_avg).sum::<f64>() / stats.len() as f64;
    if avg_rtt > 300.0 {
        score = score.max(25);
        recommendations.push(format!(
            "🔴 Very high latency ({:.0}ms). Game servers may time out.",
            avg_rtt
        ));
    } else if avg_rtt > 100.0 {
        score = score.max(15);
        recommendations.push(format!(
            "🟡 High latency ({:.0}ms). Online games may lag.",
            avg_rtt
        ));
    }

    score.min(30)
}

fn calculate_rssi_score(result: Option<&RssiResult>, _recommendations: &mut Vec<String>) -> u32 {
    let Some(rssi) = result else {
        return 12;
    };

    let Some(dbm) = rssi.rssi_dbm else {
        return 12;
    };

    if dbm < -80 {
        25
    } else if dbm < -70 {
        18
    } else if dbm < -60 {
        10
    } else if dbm < -50 {
        5
    } else {
        0
    }
}

fn calculate_dns_score(results: &[DnsResult], _recommendations: &mut Vec<String>) -> u32 {
    if results.is_empty() {
        return 10;
    }

    let total = results.len() as f64;
    let failures = results.iter().filter(|r| !r.success).count() as f64;
    let failure_rate = failures / total * 100.0;

    let mut score = 0u32;

    if failure_rate > 50.0 {
        score += 20;
    } else if failure_rate > 10.0 {
        score += 12;
    }

    let successful: Vec<f64> = results.iter().filter_map(|r| r.response_time_ms).collect();
    if !successful.is_empty() {
        let avg_time = successful.iter().sum::<f64>() / successful.len() as f64;
        if avg_time > 200.0 {
            score = score.max(15);
        }
    }

    score.min(20)
}

fn calculate_jitter_score(stats: &[PingStats], recommendations: &mut Vec<String>) -> u32 {
    if stats.is_empty() {
        return 7;
    }

    let avg_jitter: f64 = stats.iter().map(|s| s.jitter).sum::<f64>() / stats.len() as f64;

    if avg_jitter > 50.0 {
        recommendations.push(format!("🔴 Very high jitter ({:.1}ms).", avg_jitter));
        15
    } else if avg_jitter > 20.0 {
        recommendations.push(format!("🟡 Elevated jitter ({:.1}ms).", avg_jitter));
        10
    } else if avg_jitter > 10.0 {
        5
    } else {
        0
    }
}

fn calculate_consistency_score(stats: &[PingStats]) -> u32 {
    if stats.is_empty() {
        return 5;
    }

    let mut total_variance = 0.0;
    let mut count = 0;

    for stat in stats {
        if stat.rtt_avg > 0.0 {
            let range = stat.rtt_max - stat.rtt_min;
            let cv = range / stat.rtt_avg;
            total_variance += cv;
            count += 1;
        }
    }

    if count == 0 {
        return 5;
    }

    let avg_cv = total_variance / count as f64;

    if avg_cv > 2.0 {
        10
    } else if avg_cv > 1.0 {
        7
    } else if avg_cv > 0.5 {
        4
    } else {
        0
    }
}

fn calculate_mtu_score(results: &[MtuResult], _recommendations: &mut Vec<String>) -> u32 {
    if results.is_empty() {
        return 0;
    }

    let min_mtu = results.iter().map(|r| r.max_mtu).min().unwrap_or(1500);

    if min_mtu == 0 {
        return 5;
    }

    if min_mtu < 1200 {
        10
    } else if min_mtu < 1400 {
        5
    } else {
        0
    }
}

// ─── Output ──────────────────────────────────────────────────────────────────

/// Print the final diagnosis report
fn print_diagnosis_report(risk: &RiskScore) {
    println!(
        "\n{}",
        "╔══════════════════════════════════════════════════════╗".bold()
    );
    println!(
        "{}",
        "║              Diagnosis Result                        ║".bold()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════════════════╝".bold()
    );

    // Risk score with visual bar
    let score_bar_width = 40;
    let filled = (risk.total as usize * score_bar_width / 100).min(score_bar_width);
    let empty = score_bar_width - filled;

    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
    let colored_bar = match risk.level {
        RiskLevel::Stable => bar.green(),
        RiskLevel::SlightlyUnstable => bar.yellow(),
        RiskLevel::Unstable => bar.red(),
        RiskLevel::VeryUnstable => bar.red().bold(),
    };

    println!();
    println!(
        "  Disconnect Risk Score: {}/100",
        match risk.level {
            RiskLevel::Stable => format!("{}", risk.total).green(),
            RiskLevel::SlightlyUnstable => format!("{}", risk.total).yellow(),
            RiskLevel::Unstable => format!("{}", risk.total).red(),
            RiskLevel::VeryUnstable => format!("{}", risk.total).red().bold(),
        }
    );
    println!("  [{}]", colored_bar);
    println!();

    let level_str = format!("  Level: {}", risk.level);
    match risk.level {
        RiskLevel::Stable => println!("{}", level_str.green()),
        RiskLevel::SlightlyUnstable => println!("{}", level_str.yellow()),
        RiskLevel::Unstable => println!("{}", level_str.red()),
        RiskLevel::VeryUnstable => println!("{}", level_str.red().bold()),
    }

    // Score breakdown
    println!("\n  {}", "Score Breakdown:".bold());
    println!(
        "    Ping Stability:  {:>2}/30  {}",
        risk.ping_score,
        score_dots(risk.ping_score, 30)
    );
    println!(
        "    WiFi Signal:     {:>2}/25  {}",
        risk.rssi_score,
        score_dots(risk.rssi_score, 25)
    );
    println!(
        "    DNS Resolution:  {:>2}/20  {}",
        risk.dns_score,
        score_dots(risk.dns_score, 20)
    );
    println!(
        "    Jitter:          {:>2}/15  {}",
        risk.jitter_score,
        score_dots(risk.jitter_score, 15)
    );
    println!(
        "    Consistency:     {:>2}/10  {}",
        risk.consistency_score,
        score_dots(risk.consistency_score, 10)
    );
    println!(
        "    MTU:             {:>2}/10  {}",
        risk.mtu_score,
        score_dots(risk.mtu_score, 10)
    );

    // ── Root Cause Analysis ──────────────────────────────────
    print_root_cause_analysis(&risk.root_cause);

    // General recommendations
    if !risk.recommendations.is_empty() {
        println!("\n  {}", "Observations:".bold());
        for rec in &risk.recommendations {
            println!("    {}", rec);
        }
    }

    println!();
}

/// Print root cause analysis section
fn print_root_cause_analysis(rca: &RootCauseAnalysis) {
    println!("\n  {}", "═══ Root Cause Analysis ═══".bold().cyan());

    // Network path diagram
    println!("\n  {}", "Network Path Health:".bold());
    println!();
    for comp in &rca.components {
        if comp.component == NetworkComponent::ClientDevice {
            continue; // skip client for cleaner output
        }

        let (icon, color_status) = match comp.status {
            ComponentStatus::Healthy => ("✓", format!("{}", comp.status).green()),
            ComponentStatus::Degraded => ("⚠", format!("{}", comp.status).yellow()),
            ComponentStatus::Failing => ("✗", format!("{}", comp.status).red()),
            ComponentStatus::Unknown => ("?", format!("{}", comp.status).dimmed()),
        };

        let bar = component_bar(comp.severity_score);
        println!(
            "    {} {:<25} [{}] {}",
            icon,
            comp.component.to_string(),
            bar,
            color_status
        );

        // Show evidence (compact)
        for ev in &comp.evidence {
            println!("      {} {}", "·".dimmed(), ev.dimmed());
        }
    }

    // Primary suspect
    println!();
    if rca.primary_suspect != NetworkComponent::None {
        let confidence_pct = (rca.confidence * 100.0) as u32;
        println!(
            "  {} {} (confidence: {}%)",
            "▶ Primary Suspect:".bold().red(),
            rca.primary_suspect.to_string().red().bold(),
            confidence_pct
        );
    } else {
        println!(
            "  {} {}",
            "▶ Primary Suspect:".bold().green(),
            "No significant issue detected".green()
        );
    }

    // Action items
    if !rca.action_items.is_empty() {
        println!(
            "\n  {}",
            "═══ Action Items (何をすべきか) ═══".bold().cyan()
        );
        println!();

        for (i, item) in rca.action_items.iter().enumerate() {
            let priority_badge = match item.priority {
                ActionPriority::Critical => format!("[{}]", item.priority).red().bold(),
                ActionPriority::High => format!("[{}]", item.priority).red(),
                ActionPriority::Medium => format!("[{}]", item.priority).yellow(),
                ActionPriority::Low => format!("[{}]", item.priority).dimmed(),
            };

            println!(
                "    {}. {} {} ({})",
                i + 1,
                priority_badge,
                item.action,
                item.component
            );
            println!("       {} {}", "理由:".dimmed(), item.reason.dimmed());
        }
    }
}

/// Create a component health bar
fn component_bar(score: u32) -> String {
    let blocks = 10;
    let filled = (score as usize * blocks / 100).min(blocks);
    let empty = blocks - filled;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));

    if filled <= 2 {
        bar.green().to_string()
    } else if filled <= 5 {
        bar.yellow().to_string()
    } else {
        bar.red().to_string()
    }
}

/// Get a severity icon
fn severity_icon(severity: Severity) -> colored::ColoredString {
    match severity {
        Severity::Ok => "✓".green(),
        Severity::Warn => "⚠".yellow(),
        Severity::Error => "✗".red(),
    }
}

/// Create a visual dot indicator for score components
fn score_dots(score: u32, max: u32) -> String {
    let pct = if max > 0 {
        (score as f64 / max as f64 * 10.0) as usize
    } else {
        0
    };

    let filled = "●".repeat(pct.min(10));
    let empty = "○".repeat(10 - pct.min(10));
    let bar = format!("{}{}", filled, empty);

    if pct <= 3 {
        bar.green().to_string()
    } else if pct <= 6 {
        bar.yellow().to_string()
    } else {
        bar.red().to_string()
    }
}
