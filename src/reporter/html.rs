use anyhow::Result;
use std::fs;
use std::path::Path;
use crate::types::{AnalysisResult, RiskLevel};

pub fn report(results: &[AnalysisResult], output: Option<&Path>) -> Result<()> {
    let output_path = output.unwrap_or_else(|| Path::new("report.html"));
    
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let html_content = generate_html(results);
    fs::write(output_path, html_content)?;
    
    println!("📄 HTML report generated: {}", output_path.display());
    Ok(())
}

fn generate_html(results: &[AnalysisResult]) -> String {
    let mut findings_html = String::new();
    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;

    for result in results {
        for finding in &result.findings {
             match finding.risk_level {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }

            let severity_class = match finding.risk_level {
                RiskLevel::Critical => "critical",
                RiskLevel::High => "high",
                RiskLevel::Medium => "medium",
                RiskLevel::Low => "low",
            };

            findings_html.push_str(&format!(
                r#"
                <div class="finding {}">
                    <div class="header">
                        <span class="badge {}">{}</span>
                        <span class="id">{}</span>
                        <span class="file">{}</span>
                    </div>
                    <div class="details">
                        <h3>{}</h3>
                        <p><strong>Description:</strong> {}</p>
                        <p><strong>Pattern Matched:</strong> <code>{}</code></p>
                        <p><strong>Line:</strong> {}</p>
                        <p><strong>Remediation:</strong> {}</p>
                    </div>
                </div>
                "#,
                severity_class,
                severity_class,
                finding.risk_level.as_str(),
                finding.threat_id,
                result.artifact.path.display(),
                finding.description,
                finding.description, // Use description as title for now or split
                finding.matched_pattern.replace("<", "&lt;").replace(">", "&gt;"),
                finding.line_number.unwrap_or(0),
                finding.recommendation
            ));
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Dev Shield Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, 'Open Sans', 'Helvetica Neue', sans-serif; line-height: 1.6; color: #333; max-width: 1200px; margin: 0 auto; padding: 20px; }}
        h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
        .summary {{ display: flex; gap: 20px; margin-bottom: 30px; }}
        .card {{ background: #f5f5f5; padding: 15px; border-radius: 8px; flex: 1; text-align: center; }}
        .card h2 {{ margin: 0; font-size: 2em; }}
        .card small {{ color: #666; text-transform: uppercase; font-size: 0.8em; letter-spacing: 1px; }}
        
        .finding {{ border: 1px solid #ddd; border-radius: 8px; margin-bottom: 20px; overflow: hidden; }}
        .header {{ padding: 10px 15px; background: #f9f9f9; border-bottom: 1px solid #eee; display: flex; align-items: center; gap: 15px; }}
        .details {{ padding: 15px; }}
        
        .badge {{ padding: 4px 8px; border-radius: 4px; color: white; font-weight: bold; font-size: 0.8em; }}
        .badge.critical {{ background: #d32f2f; }}
        .badge.high {{ background: #f57c00; }}
        .badge.medium {{ background: #1976d2; }}
        .badge.low {{ background: #388e3c; }}
        
        .finding.critical {{ border-left: 5px solid #d32f2f; }}
        .finding.high {{ border-left: 5px solid #f57c00; }}
        .finding.medium {{ border-left: 5px solid #1976d2; }}
        .finding.low {{ border-left: 5px solid #388e3c; }}

        code {{ background: #eee; padding: 2px 5px; border-radius: 3px; font-family: monospace; word-break: break-all; }}
        .file {{ font-family: monospace; color: #555; }}
    </style>
</head>
<body>
    <h1>🛡️ AI Dev Shield Security Report</h1>
    
    <div class="summary">
        <div class="card"><h2>{}</h2><small>Critical</small></div>
        <div class="card"><h2>{}</h2><small>High</small></div>
        <div class="card"><h2>{}</h2><small>Medium</small></div>
        <div class="card"><h2>{}</h2><small>Low</small></div>
    </div>

    <div class="findings">
        {}
    </div>
</body>
</html>"#,
        critical, high, medium, low, findings_html
    )
}
