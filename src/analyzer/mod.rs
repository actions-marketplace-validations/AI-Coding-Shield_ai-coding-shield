use anyhow::Result;
use regex::Regex;

mod packages; // Add this line

use crate::catalog::ThreatCatalog;
use crate::types::{Artifact, AnalysisResult, Finding, RiskLevel};

use crate::scanner::vuln_db::VulnerabilityScanner;

pub struct Analyzer {
    catalog: ThreatCatalog,
    vuln_scanner: VulnerabilityScanner,
}

impl Analyzer {
    pub fn new(catalog: ThreatCatalog) -> Self {
        Self { 
            catalog,
            vuln_scanner: VulnerabilityScanner::new(),
        }
    }

    pub async fn analyze(&self, artifacts: &[Artifact]) -> Result<Vec<AnalysisResult>> {
        let mut results = Vec::new();

        for artifact in artifacts {
            let result = self.analyze_artifact(artifact).await?;
            results.push(result);
        }

        Ok(results)
    }

    async fn analyze_artifact(&self, artifact: &Artifact) -> Result<AnalysisResult> {
        let mut result = AnalysisResult::new(artifact.clone());

        // Get all threat rules
        let rules = self.catalog.all_rules();

        // Analyze each command in the artifact
        for (cmd_idx, command) in artifact.metadata.commands.iter().enumerate() {
            for rule in &rules {
                // Compile regex pattern
                let pattern = match Regex::new(&rule.pattern) {
                    Ok(p) => p,
                    Err(_) => continue, // Skip invalid patterns
                };

                // Check if command matches the pattern
                if pattern.is_match(command) {
                    // Check for false positives
                    let is_false_positive = rule.false_positives.iter().any(|fp| {
                        Regex::new(fp).map(|r| r.is_match(command)).unwrap_or(false)
                    });

                    if is_false_positive {
                        continue;
                    }

                    // Calculate risk score with context
                    let has_network = command.contains("curl") 
                        || command.contains("wget") 
                        || command.contains("nc");
                    
                    let mut risk_score = rule.calculate_score(
                        artifact.metadata.has_auto_run,
                        has_network,
                    );

                    // Determine risk level from score
                    let mut risk_level = if risk_score >= 80 {
                        RiskLevel::Critical
                    } else if risk_score >= 60 {
                        RiskLevel::High
                    } else if risk_score >= 30 {
                        RiskLevel::Medium
                    } else {
                        RiskLevel::Low
                    };

                    // Build flags
                    let mut flags = Vec::new();
                    if artifact.metadata.has_auto_run {
                        flags.push("Auto-run enabled".to_string());
                    }
                    if !artifact.metadata.has_turbo_annotation && artifact.metadata.has_auto_run {
                        flags.push("Auto-run without turbo annotation".to_string());
                    }

                    // Find the category for MITRE/CWE info
                    let (mitre_id, cwe_id) = self.catalog.categories.iter()
                        .find(|cat| cat.rules.iter().any(|r| r.id == rule.id))
                        .map(|cat| (cat.mitre_id.clone(), cat.cwe_id.clone()))
                        .unwrap_or((None, None));

                    // DYNAMIC ANALYSIS: Package extraction
                    let mut extra_desc = String::new();
                    
                    if rule.id.starts_with("PKG") || rule.id.starts_with("TYPO") {
                        if let Some(typo) = self.check_command_for_typos(command) {
                            extra_desc = format!("\nPossible typosquatting detected! Did you mean '{}'?", typo);
                            // Escalate risk if typo found
                            if risk_score < 90 {
                                risk_score = 90; // Critical
                                risk_level = RiskLevel::Critical;
                            }
                        }
                    }

                    // DYNAMIC: Vulnerability Check (only if command is package install)
                    if rule.id.starts_with("PKG") {
                         if let Some((eco, pkg)) = self.extract_package_info(command) {
                             // Only check if we haven't found critical risk yet (optimization)
                             if let Ok(Some(vuln_info)) = self.vuln_scanner.check_package(eco, pkg).await {
                                 extra_desc.push_str(&format!("\n❌ VULNERABILITY ALERT: {}", vuln_info));
                                 if risk_score < 60 {
                                     risk_score = 60; // High
                                     risk_level = RiskLevel::High;
                                 }
                             }
                         }
                    }

                    let finding = Finding {
                        artifact_path: artifact.path.clone(),
                        threat_id: rule.id.clone(),
                        threat_name: rule.description.clone(),
                        risk_level,
                        risk_score,
                        line_number: Some(cmd_idx + 1),
                        matched_pattern: command.clone(),
                        description: format!("{}{}", rule.description, extra_desc),
                        recommendation: rule.remediation.clone(),
                        mitre_id,
                        cwe_id,
                        flags,
                    };

                    result.add_finding(finding);
                }
            }
        }

        Ok(result)
    }

    fn check_command_for_typos(&self, command: &str) -> Option<String> {
        // Simple extraction for MVP
        // npm install package
        if command.contains("npm install") || command.contains("npm i ") {
            let parts: Vec<&str> = command.split_whitespace().collect();
            for part in parts {
                if part.starts_with("-") || part == "npm" || part == "install" || part == "i" {
                    continue;
                }
                // Check extracted word
                if let Some(target) = packages::check_typosquatting(part, &packages::POPULAR_NPM) {
                    return Some(format!("{} (npm matched {})", part, target));
                }
            }
        }
        
        // pip install package
        if command.contains("pip install") {
            let parts: Vec<&str> = command.split_whitespace().collect();
            for part in parts {
                if part.starts_with("-") || part == "pip" || part == "install" {
                    continue;
                }
                if let Some(target) = packages::check_typosquatting(part, &packages::POPULAR_PIP) {
                    return Some(format!("{} (pip matched {})", part, target));
                }
            }
        }

        // cargo install package
        if command.contains("cargo install") {
             let parts: Vec<&str> = command.split_whitespace().collect();
            for part in parts {
                if part.starts_with("-") || part == "cargo" || part == "install" {
                    continue;
                }
                if let Some(target) = packages::check_typosquatting(part, &packages::POPULAR_CRATES) {
                    return Some(format!("{} (cargo matched {})", part, target));
                }
            }
        }

        None
    }

    fn extract_package_info<'a>(&self, command: &'a str) -> Option<(&'static str, &'a str)> {
        let parts: Vec<&str> = command.split_whitespace().collect();
        if command.contains("npm install") || command.contains("npm i ") {
            for part in &parts {
                if !part.starts_with("-") && *part != "npm" && *part != "install" && *part != "i" {
                    return Some(("npm", part));
                }
            }
        }
        if command.contains("pip install") {
             for part in &parts {
                if !part.starts_with("-") && *part != "pip" && *part != "install" {
                    return Some(("PyPI", part));
                }
            }
        }
        if command.contains("cargo install") {
             for part in &parts {
                if !part.starts_with("-") && *part != "cargo" && *part != "install" {
                    return Some(("crates.io", part)); // OSV uses crates.io
                }
            }
        }
        None
    }
}

