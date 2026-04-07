//! DNS lookup latency measurement module

use crate::{MeasurementRecord, Severity};
use anyhow::Result;
use chrono::Local;
use colored::Colorize;
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::AsyncResolver;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub servers: Vec<DnsServer>,
    pub domains: Vec<String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct DnsServer {
    pub name: String,
    pub addr: IpAddr,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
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
            domains: vec![
                "google.com".to_string(),
                "amazon.com".to_string(),
                "cloudflare.com".to_string(),
            ],
            timeout: Duration::from_secs(5),
        }
    }
}

pub fn game_console_domains() -> Vec<String> {
    vec![
        "eshop.nintendo.net".to_string(),
        "ctest.cdn.nintendo.net".to_string(),
        "conntest.nintendowifi.net".to_string(),
        "store.playstation.com".to_string(),
        "xbox.com".to_string(),
    ]
}

#[derive(Debug, Clone)]
pub struct DnsResult {
    pub server_name: String,
    pub server_addr: IpAddr,
    pub domain: String,
    pub response_time_ms: Option<f64>,
    pub resolved_addrs: Vec<IpAddr>,
    pub success: bool,
    pub timed_out: bool,
    pub severity: Severity,
}

impl std::fmt::Display for DnsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.success {
            write!(
                f,
                "{} -> {} via {} ({:.1}ms)",
                self.domain,
                self.resolved_addrs
                    .first()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "?".to_string()),
                self.server_name,
                self.response_time_ms.unwrap_or(0.0)
            )
        } else if self.timed_out {
            write!(f, "{} -> TIMEOUT via {}", self.domain, self.server_name)
        } else {
            write!(f, "{} -> FAILED via {}", self.domain, self.server_name)
        }
    }
}

pub async fn dns_lookup(
    server: &DnsServer,
    domain: &str,
    query_timeout: Duration,
) -> Result<DnsResult> {
    let socket_addr = SocketAddr::new(server.addr, 53);
    let ns_config = NameServerConfig::new(socket_addr, Protocol::Udp);
    let mut resolver_config = ResolverConfig::new();
    resolver_config.add_name_server(ns_config);
    let mut opts = ResolverOpts::default();
    opts.timeout = query_timeout;
    opts.attempts = 1;

    let resolver = AsyncResolver::tokio(resolver_config, opts);
    let start = Instant::now();

    match tokio::time::timeout(query_timeout, resolver.lookup_ip(domain)).await {
        Ok(Ok(lookup)) => {
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let addrs: Vec<IpAddr> = lookup.iter().collect();
            let severity = assess_dns_time(elapsed_ms);
            debug!(
                "DNS: {} resolved via {} in {:.1}ms",
                domain, server.name, elapsed_ms
            );
            Ok(DnsResult {
                server_name: server.name.clone(),
                server_addr: server.addr,
                domain: domain.to_string(),
                response_time_ms: Some(elapsed_ms),
                resolved_addrs: addrs,
                success: true,
                timed_out: false,
                severity,
            })
        }
        Ok(Err(e)) => {
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            debug!("DNS: {} lookup failed via {}: {}", domain, server.name, e);
            Ok(DnsResult {
                server_name: server.name.clone(),
                server_addr: server.addr,
                domain: domain.to_string(),
                response_time_ms: Some(elapsed_ms),
                resolved_addrs: vec![],
                success: false,
                timed_out: false,
                severity: Severity::Error,
            })
        }
        Err(_) => {
            warn!("DNS: {} lookup timed out via {}", domain, server.name);
            Ok(DnsResult {
                server_name: server.name.clone(),
                server_addr: server.addr,
                domain: domain.to_string(),
                response_time_ms: None,
                resolved_addrs: vec![],
                success: false,
                timed_out: true,
                severity: Severity::Error,
            })
        }
    }
}

pub async fn run_dns_benchmark(
    config: &DnsConfig,
    records: &mut Vec<MeasurementRecord>,
) -> Result<Vec<DnsResult>> {
    let mut results = Vec::new();
    println!("\n{}", "━━━ DNS Lookup Benchmark ━━━".bold());

    for server in &config.servers {
        println!("\n  {} ({}):", server.name.cyan(), server.addr);
        for domain in &config.domains {
            let result = dns_lookup(server, domain, config.timeout).await?;
            records.push(MeasurementRecord {
                timestamp: Local::now(),
                measurement_type: "DNS".to_string(),
                target: format!("{}@{}", domain, server.name),
                value: result.response_time_ms.unwrap_or(0.0),
                unit: "ms".to_string(),
                severity: format!("{}", result.severity),
                detail: if result.success {
                    format!(
                        "resolved={}",
                        result
                            .resolved_addrs
                            .iter()
                            .map(|a| a.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                } else if result.timed_out {
                    "TIMEOUT".to_string()
                } else {
                    "FAILED".to_string()
                },
            });
            print_dns_result(&result);
            results.push(result);
        }
    }
    println!();
    Ok(results)
}

fn print_dns_result(result: &DnsResult) {
    if result.success {
        let time_str = format!("{:.1}ms", result.response_time_ms.unwrap_or(0.0));
        let colored_time = match result.severity {
            Severity::Ok => time_str.green(),
            Severity::Warn => time_str.yellow(),
            Severity::Error => time_str.red(),
        };
        let icon = match result.severity {
            Severity::Ok => "✓".green(),
            Severity::Warn => "⚠".yellow(),
            Severity::Error => "✗".red(),
        };
        println!(
            "    {} {} -> {} ({})",
            icon,
            result.domain,
            result
                .resolved_addrs
                .first()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".to_string()),
            colored_time
        );
    } else if result.timed_out {
        println!("    {} {} -> {}", "✗".red(), result.domain, "TIMEOUT".red());
    } else {
        println!("    {} {} -> {}", "✗".red(), result.domain, "FAILED".red());
    }
}

fn assess_dns_time(ms: f64) -> Severity {
    if ms <= 50.0 {
        Severity::Ok
    } else if ms <= 200.0 {
        Severity::Warn
    } else {
        Severity::Error
    }
}

pub async fn add_gateway_dns(config: &mut DnsConfig) {
    match crate::platform::get_default_gateway().await {
        Ok(gateway) => {
            config.servers.push(DnsServer {
                name: format!("Gateway ({})", gateway),
                addr: gateway,
            });
        }
        Err(e) => {
            debug!("Could not detect default gateway: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assess_dns_time() {
        assert_eq!(assess_dns_time(10.0), Severity::Ok);
        assert_eq!(assess_dns_time(100.0), Severity::Warn);
        assert_eq!(assess_dns_time(500.0), Severity::Error);
    }
}
