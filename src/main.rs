//! WifiAudit — WiFi connection diagnostic and monitoring tool

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

use wifiaudit::dns::{self, DnsConfig, DnsServer};
use wifiaudit::ping::PingConfig;
use wifiaudit::reporter::{self, CsvLogger, ReportFormat};
use wifiaudit::switch::SwitchConfig;
use wifiaudit::{rssi, MeasurementRecord};

#[derive(Parser)]
#[command(
    name = "wifiaudit",
    version,
    about = "WiFi connection diagnostic and monitoring tool",
    long_about = "Diagnose WiFi connection issues including latency, packet loss, signal strength, DNS resolution, and Nintendo Switch disconnect causes."
)]
struct Cli {
    #[arg(short, long, default_value = "60")]
    duration: u64,
    #[arg(short, long, default_value = "1")]
    interval: u64,
    #[arg(short, long, default_value = "./logs")]
    output: String,
    #[arg(short, long)]
    verbose: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Continuous WiFi monitoring (Ping + RSSI + DNS)
    Monitor {
        #[arg(long, value_delimiter = ',')]
        targets: Option<Vec<String>>,
    },
    /// Ping measurement only
    Ping {
        #[arg(short, long, value_delimiter = ',', default_value = "8.8.8.8,1.1.1.1")]
        target: Vec<String>,
    },
    /// Get WiFi signal strength (RSSI)
    Rssi,
    /// DNS lookup latency measurement
    Dns {
        #[arg(long, value_delimiter = ',')]
        servers: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        domains: Option<Vec<String>>,
        #[arg(long)]
        game: bool,
    },
    /// Nintendo Switch disconnect diagnosis mode
    SwitchMode,
    /// Generate a report from existing log files
    Report {
        #[arg(short, long)]
        file: PathBuf,
        #[arg(short = 'F', long, default_value = "markdown")]
        format: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = if cli.verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::new("info")
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    print_banner();

    let output_dir = PathBuf::from(&cli.output);
    let mut records: Vec<MeasurementRecord> = Vec::new();

    match cli.command {
        Commands::Monitor { targets } => {
            run_monitor(
                targets,
                cli.duration,
                cli.interval,
                &output_dir,
                &mut records,
            )
            .await?
        }
        Commands::Ping { target } => {
            run_ping(
                target,
                cli.duration,
                cli.interval,
                &output_dir,
                &mut records,
            )
            .await?
        }
        Commands::Rssi => {
            rssi::run_rssi_monitor(&mut records).await?;
        }
        Commands::Dns {
            servers,
            domains,
            game,
        } => run_dns(servers, domains, game, &output_dir, &mut records).await?,
        Commands::SwitchMode => {
            run_switch_mode(cli.duration, cli.interval, &output_dir, &mut records).await?
        }
        Commands::Report { file, format } => run_report(&file, &format, &output_dir)?,
    }
    Ok(())
}

fn print_banner() {
    println!();
    println!("{}", "  ╦ ╦╦╔═╗╦  ╔═╗╦ ╦╔╦╗╦╔╦╗".cyan().bold());
    println!("{}", "  ║║║║╠╣ ║  ╠═╣║ ║ ║║║ ║ ".cyan().bold());
    println!("{}", "  ╚╩╝╩╚  ╩  ╩ ╩╚═╝═╩╝╩ ╩ ".cyan().bold());
    println!(
        "  {}",
        "WiFi Connection Diagnostic Tool v0.1.0".white().dimmed()
    );
    println!();
}

async fn run_monitor(
    targets: Option<Vec<String>>,
    duration: u64,
    interval: u64,
    output_dir: &Path,
    records: &mut Vec<MeasurementRecord>,
) -> Result<()> {
    println!("{}", "▶ Starting WiFi Monitor".bold());
    println!("  Duration: {}s | Interval: {}s", duration, interval);
    println!();

    println!("{}", "━━━ WiFi Signal Check ━━━".bold());
    if let Err(e) = rssi::run_rssi_monitor(records).await {
        println!("  {} Could not get RSSI: {}", "⚠".yellow(), e);
    }

    println!("{}", "━━━ Ping Monitoring ━━━".bold());
    let ping_targets =
        targets.unwrap_or_else(|| vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]);
    let ping_config = PingConfig {
        targets: ping_targets,
        count: 1,
        timeout: Duration::from_secs(5),
        interval: Duration::from_secs(interval),
        duration: Duration::from_secs(duration),
    };
    let ping_stats = wifiaudit::ping::run_ping_monitor(&ping_config, records).await?;
    println!("\n{}", "━━━ Ping Summary ━━━".bold());
    for stat in &ping_stats {
        println!("  {}", stat);
    }

    let mut dns_config = DnsConfig::default();
    dns::add_gateway_dns(&mut dns_config).await;
    let _dns_results = dns::run_dns_benchmark(&dns_config, records).await?;

    save_records(records, output_dir)?;
    let report_content = reporter::generate_markdown_report(records);
    let reports_dir = output_dir.parent().unwrap_or(output_dir).join("reports");
    let report_path = reporter::save_report(&report_content, &reports_dir, ReportFormat::Markdown)?;
    println!(
        "\n{} Report saved to: {}",
        "✓".green(),
        report_path.display()
    );
    Ok(())
}

async fn run_ping(
    targets: Vec<String>,
    duration: u64,
    interval: u64,
    output_dir: &Path,
    records: &mut Vec<MeasurementRecord>,
) -> Result<()> {
    println!("{}", "▶ Ping Measurement".bold());
    println!(
        "  Targets: {} | Duration: {}s | Interval: {}s",
        targets.join(", "),
        duration,
        interval
    );
    println!();
    let config = PingConfig {
        targets,
        count: 1,
        timeout: Duration::from_secs(5),
        interval: Duration::from_secs(interval),
        duration: Duration::from_secs(duration),
    };
    let stats = wifiaudit::ping::run_ping_monitor(&config, records).await?;
    println!("\n{}", "━━━ Summary ━━━".bold());
    for stat in &stats {
        println!("  {}", stat);
    }
    save_records(records, output_dir)?;
    Ok(())
}

async fn run_dns(
    servers: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    include_game: bool,
    output_dir: &Path,
    records: &mut Vec<MeasurementRecord>,
) -> Result<()> {
    let mut config = if let Some(server_addrs) = servers {
        let dns_servers: Vec<DnsServer> = server_addrs
            .iter()
            .filter_map(|s| {
                s.parse::<std::net::IpAddr>().ok().map(|addr| DnsServer {
                    name: s.clone(),
                    addr,
                })
            })
            .collect();
        DnsConfig {
            servers: dns_servers,
            ..DnsConfig::default()
        }
    } else {
        DnsConfig::default()
    };
    dns::add_gateway_dns(&mut config).await;
    if let Some(custom_domains) = domains {
        config.domains = custom_domains;
    }
    if include_game {
        config.domains.extend(dns::game_console_domains());
    }
    let _results = dns::run_dns_benchmark(&config, records).await?;
    save_records(records, output_dir)?;
    Ok(())
}

async fn run_switch_mode(
    duration: u64,
    interval: u64,
    output_dir: &Path,
    records: &mut Vec<MeasurementRecord>,
) -> Result<()> {
    let config = SwitchConfig { duration, interval };
    let _risk = wifiaudit::switch::run_switch_diagnosis(&config, records).await?;
    save_records(records, output_dir)?;
    let report_content = reporter::generate_markdown_report(records);
    let reports_dir = output_dir.parent().unwrap_or(output_dir).join("reports");
    let report_path = reporter::save_report(&report_content, &reports_dir, ReportFormat::Markdown)?;
    println!("{} Report saved to: {}", "✓".green(), report_path.display());
    Ok(())
}

fn run_report(file: &Path, format: &str, output_dir: &Path) -> Result<()> {
    println!("{}", "▶ Generating Report".bold());
    let mut reader = csv::Reader::from_path(file)?;
    let records: Vec<MeasurementRecord> = reader.deserialize().filter_map(|r| r.ok()).collect();
    println!("  Records: {}", records.len());
    let report_content = reporter::generate_markdown_report(&records);
    let report_format = match format.to_lowercase().as_str() {
        "html" => ReportFormat::Html,
        _ => ReportFormat::Markdown,
    };
    let reports_dir = output_dir.parent().unwrap_or(output_dir).join("reports");
    let report_path = reporter::save_report(&report_content, &reports_dir, report_format)?;
    println!(
        "\n{} Report saved to: {}",
        "✓".green(),
        report_path.display()
    );
    Ok(())
}

fn save_records(records: &[MeasurementRecord], output_dir: &Path) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let mut logger = CsvLogger::new(output_dir)?;
    logger.write_records(records)?;
    println!(
        "\n{} Log saved to: {}",
        "✓".green(),
        logger.path().display()
    );
    Ok(())
}
