//! Log and report output module

use crate::MeasurementRecord;
use anyhow::{Context, Result};
use chrono::Local;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tracing::info;

#[derive(Debug, Clone, Copy)]
pub enum ReportFormat {
    Markdown,
    Html,
}

pub struct CsvLogger {
    writer: csv::Writer<std::fs::File>,
    path: PathBuf,
}

impl CsvLogger {
    pub fn new(output_dir: &Path) -> Result<Self> {
        fs::create_dir_all(output_dir).context(format!(
            "Failed to create output directory: {:?}",
            output_dir
        ))?;
        let filename = format!("wifiaudit_{}.csv", Local::now().format("%Y%m%d_%H%M%S"));
        let path = output_dir.join(&filename);
        let writer = csv::Writer::from_path(&path)
            .context(format!("Failed to create CSV file: {:?}", path))?;
        info!("Logging to: {:?}", path);
        Ok(Self { writer, path })
    }

    pub fn write_record(&mut self, record: &MeasurementRecord) -> Result<()> {
        self.writer.serialize(record)?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn write_records(&mut self, records: &[MeasurementRecord]) -> Result<()> {
        for record in records {
            self.writer.serialize(record)?;
        }
        self.writer.flush()?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn generate_markdown_report(records: &[MeasurementRecord]) -> String {
    let now = Local::now();
    let mut report = String::new();

    report.push_str("# WifiAudit Report\n\n");
    report.push_str(&format!(
        "**Generated:** {}\n\n",
        now.format("%Y-%m-%d %H:%M:%S")
    ));

    if records.is_empty() {
        report.push_str("No measurements recorded.\n");
        return report;
    }

    let first_ts = records.first().map(|r| r.timestamp);
    let last_ts = records.last().map(|r| r.timestamp);
    if let (Some(first), Some(last)) = (first_ts, last_ts) {
        report.push_str(&format!(
            "**Period:** {} — {}\n\n",
            first.format("%H:%M:%S"),
            last.format("%H:%M:%S")
        ));
    }

    report.push_str("---\n\n## Summary\n\n");

    // Ping summary
    let ping_records: Vec<&MeasurementRecord> = records
        .iter()
        .filter(|r| r.measurement_type == "PING" && r.value > 0.0)
        .collect();
    if !ping_records.is_empty() {
        report.push_str("### Ping\n\n| Target | Avg RTT | Min RTT | Max RTT | Severity |\n|--------|---------|---------|---------|----------|\n");
        let mut targets: Vec<String> = ping_records.iter().map(|r| r.target.clone()).collect();
        targets.sort();
        targets.dedup();
        for target in &targets {
            let target_records: Vec<&&MeasurementRecord> = ping_records
                .iter()
                .filter(|r| &r.target == target)
                .collect();
            let values: Vec<f64> = target_records.iter().map(|r| r.value).collect();
            let avg = values.iter().sum::<f64>() / values.len() as f64;
            let min = values.iter().cloned().fold(f64::MAX, f64::min);
            let max = values.iter().cloned().fold(f64::MIN, f64::max);
            let worst_severity = target_records
                .iter()
                .map(|r| r.severity.as_str())
                .max_by(|a, b| severity_ord(a).cmp(&severity_ord(b)))
                .unwrap_or("OK")
                .to_string();
            report.push_str(&format!(
                "| {} | {:.1}ms | {:.1}ms | {:.1}ms | {} |\n",
                target,
                avg,
                min,
                max,
                severity_badge(&worst_severity)
            ));
        }
        report.push('\n');
    }

    // RSSI summary
    let rssi_records: Vec<&MeasurementRecord> = records
        .iter()
        .filter(|r| r.measurement_type == "RSSI")
        .collect();
    if !rssi_records.is_empty() {
        report.push_str("### WiFi Signal Strength\n\n| Network | RSSI | Severity | Details |\n|---------|------|----------|----------|\n");
        for record in &rssi_records {
            report.push_str(&format!(
                "| {} | {:.0} dBm | {} | {} |\n",
                record.target,
                record.value,
                severity_badge(&record.severity),
                record.detail
            ));
        }
        report.push('\n');
    }

    // DNS summary
    let dns_records: Vec<&MeasurementRecord> = records
        .iter()
        .filter(|r| r.measurement_type == "DNS")
        .collect();
    if !dns_records.is_empty() {
        report.push_str("### DNS Lookup\n\n| Target | Response Time | Severity | Details |\n|--------|--------------|----------|----------|\n");
        for record in &dns_records {
            report.push_str(&format!(
                "| {} | {:.1}ms | {} | {} |\n",
                record.target,
                record.value,
                severity_badge(&record.severity),
                record.detail
            ));
        }
        report.push('\n');
    }

    // MTU summary
    let mtu_records: Vec<&MeasurementRecord> = records
        .iter()
        .filter(|r| r.measurement_type == "MTU")
        .collect();
    if !mtu_records.is_empty() {
        report.push_str("### MTU Path Discovery\n\n| Target | MTU Size | Severity | Details |\n|--------|----------|----------|----------|\n");
        for record in &mtu_records {
            report.push_str(&format!(
                "| {} | {:.0} bytes | {} | {} |\n",
                record.target,
                record.value,
                severity_badge(&record.severity),
                record.detail
            ));
        }
        report.push('\n');
    }

    // Anomalies
    let anomalies: Vec<&MeasurementRecord> = records
        .iter()
        .filter(|r| r.severity == "WARN" || r.severity == "ERROR")
        .collect();
    if !anomalies.is_empty() {
        report.push_str("---\n\n## ⚠ Anomalies Detected\n\n| Time | Type | Target | Value | Severity | Detail |\n|------|------|--------|-------|----------|--------|\n");
        for record in &anomalies {
            report.push_str(&format!(
                "| {} | {} | {} | {:.1} {} | {} | {} |\n",
                record.timestamp.format("%H:%M:%S"),
                record.measurement_type,
                record.target,
                record.value,
                record.unit,
                severity_badge(&record.severity),
                record.detail
            ));
        }
        report.push('\n');
    }

    report
}

pub fn save_report(content: &str, output_dir: &Path, format: ReportFormat) -> Result<PathBuf> {
    fs::create_dir_all(output_dir).context("Failed to create reports directory")?;
    let ext = match format {
        ReportFormat::Markdown => "md",
        ReportFormat::Html => "html",
    };
    let filename = format!(
        "wifiaudit_report_{}.{}",
        Local::now().format("%Y%m%d_%H%M%S"),
        ext
    );
    let path = output_dir.join(&filename);
    let final_content = match format {
        ReportFormat::Markdown => content.to_string(),
        ReportFormat::Html => markdown_to_html(content),
    };
    let mut file =
        fs::File::create(&path).context(format!("Failed to create report file: {:?}", path))?;
    file.write_all(final_content.as_bytes())?;
    info!("Report saved to: {:?}", path);
    Ok(path)
}

fn markdown_to_html(md: &str) -> String {
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>WifiAudit Report</title>\n");
    html.push_str("<style>\nbody { font-family: -apple-system, sans-serif; max-width: 900px; margin: 0 auto; padding: 2rem; background: #0d1117; color: #c9d1d9; }\n");
    html.push_str("h1 { color: #58a6ff; } h2 { color: #79c0ff; } h3 { color: #d2a8ff; }\n");
    html.push_str("table { border-collapse: collapse; width: 100%; margin: 1rem 0; }\n");
    html.push_str("th, td { border: 1px solid #30363d; padding: 8px 12px; text-align: left; }\nth { background: #161b22; color: #58a6ff; }\n");
    html.push_str("</style>\n</head>\n<body>\n");

    let mut in_table = false;
    for line in md.lines() {
        if let Some(h1) = line.strip_prefix("# ") {
            if in_table {
                html.push_str("</tbody></table>\n");
                in_table = false;
            }
            html.push_str(&format!("<h1>{}</h1>\n", h1));
        } else if let Some(h2) = line.strip_prefix("## ") {
            if in_table {
                html.push_str("</tbody></table>\n");
                in_table = false;
            }
            html.push_str(&format!("<h2>{}</h2>\n", h2));
        } else if let Some(h3) = line.strip_prefix("### ") {
            if in_table {
                html.push_str("</tbody></table>\n");
                in_table = false;
            }
            html.push_str(&format!("<h3>{}</h3>\n", h3));
        } else if line.starts_with("| ") && !line.contains("---") {
            if !in_table {
                html.push_str("<table><thead><tr>\n");
                for cell in line.split('|').filter(|s| !s.is_empty()) {
                    html.push_str(&format!("<th>{}</th>", cell.trim()));
                }
                html.push_str("</tr></thead><tbody>\n");
                in_table = true;
            } else {
                html.push_str("<tr>\n");
                for cell in line.split('|').filter(|s| !s.is_empty()) {
                    html.push_str(&format!("<td>{}</td>", cell.trim()));
                }
                html.push_str("</tr>\n");
            }
        } else if line == "---" {
            if in_table {
                html.push_str("</tbody></table>\n");
                in_table = false;
            }
            html.push_str("<hr>\n");
        } else if !line.trim().is_empty() && !line.starts_with("|---") {
            if in_table {
                html.push_str("</tbody></table>\n");
                in_table = false;
            }
            html.push_str(&format!("<p>{}</p>\n", line));
        }
    }
    if in_table {
        html.push_str("</tbody></table>\n");
    }
    html.push_str("</body>\n</html>\n");
    html
}

fn severity_badge(severity: &str) -> &str {
    match severity {
        "OK" => "🟢 OK",
        "WARN" => "🟡 WARN",
        "ERROR" => "🔴 ERROR",
        _ => severity,
    }
}

fn severity_ord(severity: &str) -> u8 {
    match severity {
        "OK" => 0,
        "WARN" => 1,
        "ERROR" => 2,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Local;

    #[test]
    fn test_generate_empty_report() {
        let report = generate_markdown_report(&[]);
        assert!(report.contains("WifiAudit Report"));
        assert!(report.contains("No measurements recorded"));
    }

    #[test]
    fn test_generate_report_with_records() {
        let records = vec![MeasurementRecord {
            timestamp: Local::now(),
            measurement_type: "PING".to_string(),
            target: "8.8.8.8".to_string(),
            value: 15.5,
            unit: "ms".to_string(),
            severity: "OK".to_string(),
            detail: String::new(),
        }];
        let report = generate_markdown_report(&records);
        assert!(report.contains("Ping"));
        assert!(report.contains("8.8.8.8"));
    }

    #[test]
    fn test_severity_badge() {
        assert_eq!(severity_badge("OK"), "🟢 OK");
        assert_eq!(severity_badge("WARN"), "🟡 WARN");
        assert_eq!(severity_badge("ERROR"), "🔴 ERROR");
    }
}
