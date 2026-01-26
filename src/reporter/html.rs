use anyhow::Result;
use std::fs;
use std::path::Path;
use crate::types::{AnalysisResult, RiskLevel};

pub fn report(results: &[AnalysisResult], output: Option<&Path>, show_safe: bool) -> Result<()> {
    let output_path = output.unwrap_or_else(|| Path::new("report.html"));
    
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let html_content = generate_html(results, show_safe);
    fs::write(output_path, html_content)?;
    
    println!("📄 HTML report generated: {}", output_path.display());
    Ok(())
}

fn generate_html(results: &[AnalysisResult], show_safe: bool) -> String {
    let mut all_findings: Vec<(&crate::types::Finding, &std::path::Path)> = Vec::new();
    let mut safe_html = String::new();
    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    let mut safe_count = 0;

    for result in results {
        if result.findings.is_empty() {
            safe_count += 1;
            if show_safe {
                safe_html.push_str(&format!(
                    "<div class='safe-row'>✅ <span class='file-name'>{}</span> <span class='file-path'>{}</span></div>", 
                    result.artifact.path.file_name().unwrap_or_default().to_string_lossy(),
                    result.artifact.path.display()
                ));
            }
            continue;
        }

        for finding in &result.findings {
             match finding.risk_level {
                RiskLevel::Critical => critical += 1,
                RiskLevel::High => high += 1,
                RiskLevel::Medium => medium += 1,
                RiskLevel::Low => low += 1,
            }
            all_findings.push((finding, &result.artifact.path));
        }
    }

    // Sort findings: Risk Level (Desc) -> Filename (Asc)
    all_findings.sort_by(|a, b| {
        b.0.risk_level.cmp(&a.0.risk_level) // Descending risk
            .then_with(|| a.1.cmp(b.1))     // Ascending filename
    });

    let mut findings_html = String::new();
    let mut current_risk = None;

    for (finding, path) in all_findings {
        // Add headers for sections if needed, or just rely on badges. 
        // User asked for links to sections, so let's add anchors if the risk level changes?
        // Actually, grouping by section might be better visual.
        
        let severity_class = match finding.risk_level {
            RiskLevel::Critical => "critical",
            RiskLevel::High => "high",
            RiskLevel::Medium => "medium",
            RiskLevel::Low => "low",
        };

        if current_risk != Some(finding.risk_level) {
            current_risk = Some(finding.risk_level);
            findings_html.push_str(&format!("<h2 id='{}' class='section-header {}'>{} Findings</h2>", severity_class, severity_class, finding.risk_level.as_str()));
        }

        let file_name = path.file_name().unwrap_or_default().to_string_lossy();
        
        findings_html.push_str(&format!(
            r#"
            <details class="finding {}">
                <summary class="header">
                    <span class="badge {}">{}</span>
                    <span class="id">{}</span>
                    <span class="file">{}</span>
                    <span class="expand-icon">▼</span>
                </summary>
                <div class="details">
                    <h3>{}</h3>
                    <p><strong>Description:</strong> {}</p>
                    <p><strong>Pattern Matched:</strong> <code>{}</code></p>
                    <p><strong>Line:</strong> {}</p>
                    <p><strong>Remediation:</strong> {}</p>
                    <p class="full-path"><strong>Full Path:</strong> {}</p>
                </div>
            </details>
            "#,
            severity_class,
            severity_class,
            finding.risk_level.as_str(),
            finding.threat_id,
            file_name,
            finding.description.lines().next().unwrap_or(""), // Brief summary
            finding.description.replace("\n", "<br>"),
            finding.matched_pattern.replace("<", "&lt;").replace(">", "&gt;"),
            finding.line_number.unwrap_or(0),
            finding.recommendation,
            path.display()
        ));
    }

    let safe_section = if show_safe && !safe_html.is_empty() {
        format!(r#"
            <h2 id='safe'>✅ Safe Files ({})</h2>
            <div class="safe-list">
                {}
            </div>
        "#, safe_count, safe_html)
    } else if !show_safe && safe_count > 0 {
        format!("<p style='text-align: center; color: #777;'>(Omitted {} safe files. Use --show-safe to view)</p>", safe_count)
    } else {
        String::new()
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Coding Shield Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, 'Open Sans', 'Helvetica Neue', sans-serif; line-height: 1.6; color: #333; max-width: 1200px; margin: 0 auto; padding: 20px; }}
        h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
        .summary {{ display: flex; gap: 20px; margin-bottom: 30px; flex-wrap: wrap; }}
        .card {{ background: #f5f5f5; padding: 15px; border-radius: 8px; flex: 1; text-align: center; text-decoration: none; color: inherit; transition: transform 0.2s; min-width: 150px; cursor: pointer; display: block; }}
        .card:hover {{ transform: translateY(-3px); box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .card h2 {{ margin: 0; font-size: 2em; }}
        .card small {{ color: #666; text-transform: uppercase; font-size: 0.8em; letter-spacing: 1px; }}
        
        .section-header {{ margin-top: 40px; padding-bottom: 10px; border-bottom: 2px solid; }}
        .section-header.critical {{ border-color: #d32f2f; color: #d32f2f; }}
        .section-header.high {{ border-color: #f57c00; color: #f57c00; }}
        .section-header.medium {{ border-color: #1976d2; color: #1976d2; }}
        .section-header.low {{ border-color: #388e3c; color: #388e3c; }}

        .finding {{ border: 1px solid #ddd; border-radius: 8px; margin-bottom: 10px; overflow: hidden; background: white; }}
        .finding[open] {{ box-shadow: 0 2px 4px rgba(0,0,0,0.05); }}
        
        summary.header {{ padding: 12px 15px; background: #f9f9f9; display: flex; align-items: center; gap: 15px; cursor: pointer; list-style: none; }}
        summary.header::-webkit-details-marker {{ display: none; }}
        summary.header:hover {{ background: #f0f0f0; }}
        
        .expand-icon {{ margin-left: auto; font-size: 0.8em; color: #777; transition: transform 0.2s; }}
        details[open] .expand-icon {{ transform: rotate(180deg); }}

        .details {{ padding: 20px; border-top: 1px solid #eee; background: white; }}
        
        .badge {{ padding: 4px 8px; border-radius: 4px; color: white; font-weight: bold; font-size: 0.8em; min-width: 60px; text-align: center; }}
        .badge.critical {{ background: #d32f2f; }}
        .badge.high {{ background: #f57c00; }}
        .badge.medium {{ background: #1976d2; }}
        .badge.low {{ background: #388e3c; }}
        
        .finding.critical {{ border-left: 5px solid #d32f2f; }}
        .finding.high {{ border-left: 5px solid #f57c00; }}
        .finding.medium {{ border-left: 5px solid #1976d2; }}
        .finding.low {{ border-left: 5px solid #388e3c; }}

        .safe-list {{ display: flex; flex-direction: column; gap: 5px; }}
        .safe-row {{ padding: 8px 12px; background: #f8fff8; border: 1px solid #e0eee0; border-radius: 4px; font-size: 0.9em; display: flex; align-items: center; gap: 10px; }}
        .safe-row .file-name {{ font-weight: bold; color: #166534; }}
        .safe-row .file-path {{ color: #666; font-family: monospace; font-size: 0.85em; }}

        .id {{ font-family: monospace; font-weight: bold; }}
        .file {{ font-weight: 500; }}
        code {{ background: #eee; padding: 2px 5px; border-radius: 3px; font-family: monospace; word-break: break-all; }}
        .full-path {{ color: #777; font-size: 0.9em; }}
    </style>
</head>
<body>
    <h1>🛡️ AI Coding Shield Security Report</h1>
    
    <div class="summary">
        <a href="#critical" class="card" style="border-top: 4px solid #d32f2f;"><h2>{}</h2><small>Critical</small></a>
        <a href="#high" class="card" style="border-top: 4px solid #f57c00;"><h2>{}</h2><small>High</small></a>
        <a href="#medium" class="card" style="border-top: 4px solid #1976d2;"><h2>{}</h2><small>Medium</small></a>
        <a href="#low" class="card" style="border-top: 4px solid #388e3c;"><h2>{}</h2><small>Low</small></a>
        <a href="#safe" class="card" style="background: #f0fdf4; border-top: 4px solid #166534;"><h2>{}</h2><small style="color: #166534;">Safe Files</small></a>
    </div>

    <div class="findings">
        {}
    </div>

    {}
</body>
</html>"##,
        critical, high, medium, low, safe_count, findings_html, safe_section
    )
}
