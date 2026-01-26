use anyhow::Result;
use colored::*;
use std::collections::HashMap;

use crate::types::{AnalysisResult, RiskLevel};

pub fn report(results: &[AnalysisResult], show_safe: bool) -> Result<()> {
    // Count findings by severity
    let mut counts: HashMap<RiskLevel, usize> = HashMap::new();
    let mut total_findings = 0;
    let mut safe_files = Vec::new();

    for result in results {
        if result.findings.is_empty() {
            safe_files.push(&result.artifact.path);
            continue;
        }
        for finding in &result.findings {
            *counts.entry(finding.risk_level).or_insert(0) += 1;
            total_findings += 1;
        }
    }

    // Print findings
    for result in results {
        if result.findings.is_empty() {
            continue;
        }

        println!("{}", format!("📄 {}", result.artifact.path.display()).bold());
        println!();

        for finding in &result.findings {
            let severity_str = match finding.risk_level {
                RiskLevel::Critical => "⚠️  CRITICAL".red().bold(),
                RiskLevel::High => "⚠️  HIGH".yellow().bold(),
                RiskLevel::Medium => "⚠️  MEDIUM".blue().bold(),
                RiskLevel::Low => "ℹ️  LOW".green(),
            };

            println!("{}", severity_str);
            println!("├─ {}: {}", "Threat".bold(), finding.threat_id.cyan());
            println!("├─ {}: {}", "Description".bold(), finding.threat_name);
            println!("├─ {}: {}/100", "Risk Score".bold(), finding.risk_score);
            
            if let Some(line) = finding.line_number {
                println!("├─ {}: {}", "Line".bold(), line);
            }

            if let Some(mitre) = &finding.mitre_id {
                println!("├─ {}: {}", "MITRE ATT&CK".bold(), mitre.dimmed());
            }

            if let Some(cwe) = &finding.cwe_id {
                println!("├─ {}: {}", "CWE".bold(), cwe.dimmed());
            }

            if !finding.flags.is_empty() {
                println!("├─ {}:", "Flags".bold());
                for flag in &finding.flags {
                    println!("│  • {}", flag.yellow());
                }
            }

            println!("├─ {}:", "Pattern Matched".bold());
            // Truncate long patterns
            let pattern = if finding.matched_pattern.len() > 100 {
                format!("{}...", &finding.matched_pattern[..100])
            } else {
                finding.matched_pattern.clone()
            };
            println!("│  {}", pattern.dimmed());

            println!("└─ {}:", "Recommendation".bold());
            println!("   {}", finding.recommendation.green());
            println!();
        }
    }

    // Print Safe Files if requested
    if show_safe && !safe_files.is_empty() {
        println!("{}", "━".repeat(50).green());
        println!("{}", "✅ Safe Files".bold().green());
        println!("{}", "━".repeat(50).green());
        for path in safe_files {
            println!("• {}", path.display());
        }
        println!();
    }

    // Print summary
    println!("{}", "━".repeat(50).cyan());
    println!("{}", "📊 Summary".bold().cyan());
    println!("{}", "━".repeat(50).cyan());

    if total_findings == 0 {
        println!("{}", "✅ No security risks found!".green().bold());
        if !show_safe {
             println!("{}", "(Safe files hidden. Use --show-safe to view)".dimmed());
        }
        return Ok(());
    }

    let critical = counts.get(&RiskLevel::Critical).unwrap_or(&0);
    let high = counts.get(&RiskLevel::High).unwrap_or(&0);
    let medium = counts.get(&RiskLevel::Medium).unwrap_or(&0);
    let low = counts.get(&RiskLevel::Low).unwrap_or(&0);

    println!("   {}: {}", "Critical".red().bold(), critical);
    println!("   {}: {}", "High".yellow().bold(), high);
    println!("   {}: {}", "Medium".blue(), medium);
    println!("   {}: {}", "Low".green(), low);
    println!();

    // Overall risk assessment
    let overall_risk = if *critical > 0 {
        "CRITICAL".red().bold()
    } else if *high > 0 {
        "HIGH".yellow().bold()
    } else if *medium > 0 {
        "MEDIUM".blue().bold()
    } else {
        "LOW".green()
    };

    println!("{} {}", "🚨 Overall Risk:".bold(), overall_risk);
    
    if *critical > 0 || *high > 0 {
        println!();
        println!("{}", "   ⚠️  Review and fix critical/high issues before use".yellow());
    }

    Ok(())
}
