use clap::{Parser, Subcommand};
use colored::*;
use std::path::PathBuf;

mod catalog;
mod scanner;
mod analyzer;
mod reporter;
mod types;

use crate::scanner::Scanner;
use crate::analyzer::Analyzer;
use crate::reporter::Reporter;

#[derive(Parser)]
#[command(name = "ai-coding-shield")]
#[command(author, version, about, long_about = None)]
#[command(about = "Security auditing tool for AI development workflows, skills, and MCPs")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Audit a directory for security risks
    Audit {
        /// Path to audit (e.g., .agent/, .agent/workflows/)
        #[arg(default_value = ".agent")]
        path: PathBuf,

        /// Minimum severity to report (low, medium, high, critical)
        #[arg(short, long, default_value = "low")]
        severity: String,

        /// Output format (terminal, json, html)
        #[arg(short, long, default_value = "terminal")]
        format: String,

        /// Output file (for json/html formats)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// CI mode: exit with non-zero code if risks found
        #[arg(long)]
        ci_mode: bool,

        /// Fail on severity level (low, medium, high, critical)
        #[arg(long, default_value = "critical")]
        fail_on: String,

        /// Show safe files in the report
        #[arg(long, default_value_t = false)]
        show_safe: bool,
    },

    /// Update threat catalog from public sources
    #[command(hide = true)]
    UpdateThreats {
        /// Force update even if catalog is recent
        #[arg(short, long)]
        force: bool,
    },

    /// Show information about a specific threat ID
    Info {
        /// Threat ID (e.g., CMD_001)
        threat_id: String,
    },

    /// List all known threats in the catalog
    List {
        /// Filter by category
        #[arg(short, long)]
        category: Option<String>,

        /// Filter by severity
        #[arg(short, long)]
        severity: Option<String>,
    },

    /// Manage configuration (trusted authors/domains)
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
}

#[derive(Subcommand)]
enum ConfigCommands {
    /// Manage trusted MCP authors (e.g. @modelcontextprotocol/)
    TrustedAuthors {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Manage trusted MCP domains (e.g. localhost)
    TrustedDomains {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Add a new entry
    Add {
        value: String,
    },
    /// Remove an existing entry
    Remove {
        value: String,
    },
    /// List all entries
    List,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Audit {
            path,
            severity: _,
            format,
            output,
            ci_mode,
            fail_on,
            show_safe,
        } => {
            println!("{}", "🛡️  AI Coding Shield - Security Audit".bold().cyan());
            println!("{}", "━".repeat(50).cyan());
            println!();

            // Load threat catalog
            let catalog = catalog::ThreatCatalog::load()?;
            
            // Scan directory
            let scanner = Scanner::new(path.clone());
            let artifacts = scanner.scan()?;
            
            println!("📁 Scanned: {}", path.display());
            println!("   Found {} artifacts to analyze", artifacts.len());
            println!();

            // Analyze artifacts
            let analyzer = Analyzer::new(catalog);
            let results = analyzer.analyze(&artifacts).await?;

            // Generate report
            let reporter = Reporter::new(format.as_str(), show_safe);
            reporter.report(&results, output.as_deref())?;

            // CI mode: exit with error if risks above threshold
            if ci_mode {
                let fail_level = parse_severity_level(&fail_on)?;
                let has_critical_risks = results.iter().any(|r| r.risk_level >= fail_level);
                
                if has_critical_risks {
                    eprintln!("{}", "❌ Critical risks found. Failing CI.".red().bold());
                    std::process::exit(1);
                }
            }

            Ok(())
        }


        Commands::UpdateThreats { force } => {
            println!("{}", "🔄 Updating threat catalog...".bold().cyan());
            catalog::update_catalog(force)?;
            println!("{}", "✅ Catalog updated successfully!".green().bold());
            Ok(())
        }

        Commands::Info { threat_id } => {
            let catalog = catalog::ThreatCatalog::load()?;
            catalog.show_threat_info(&threat_id)?;
            Ok(())
        }

        Commands::List { category, severity } => {
            let catalog = catalog::ThreatCatalog::load()?;
            catalog.list_threats(category.as_deref(), severity.as_deref())?;
            Ok(())
        }

        Commands::Config { command } => {
            let mut catalog = catalog::ThreatCatalog::load()?;
            let mut changed = false;

            match command {
                ConfigCommands::TrustedAuthors { action } => {
                    match action {
                        ConfigAction::Add { value } => {
                            println!("Adding trusted author: {}", value);
                            catalog.add_trusted_author(value);
                            changed = true;
                        }
                        ConfigAction::Remove { value } => {
                            if catalog.remove_trusted_author(&value) {
                                println!("Removed trusted author: {}", value);
                                changed = true;
                            } else {
                                println!("Author not found: {}", value);
                            }
                        }
                        ConfigAction::List => {
                            println!("{}", "Trusted Authors:".bold().cyan());
                            for author in &catalog.trusted_authors {
                                println!("  - {}", author);
                            }
                        }
                    }
                }
                ConfigCommands::TrustedDomains { action } => {
                    match action {
                        ConfigAction::Add { value } => {
                            println!("Adding trusted domain: {}", value);
                            catalog.add_trusted_domain(value);
                            changed = true;
                        }
                        ConfigAction::Remove { value } => {
                            if catalog.remove_trusted_domain(&value) {
                                println!("Removed trusted domain: {}", value);
                                changed = true;
                            } else {
                                println!("Domain not found: {}", value);
                            }
                        }
                        ConfigAction::List => {
                            println!("{}", "Trusted Domains:".bold().cyan());
                            for domain in &catalog.trusted_domains {
                                println!("  - {}", domain);
                            }
                        }
                    }
                }
            }

            if changed {
                catalog.save()?;
                println!("{}", "Configuration saved.".green());
            }

            Ok(())
        }
    }
}

fn parse_severity_level(s: &str) -> anyhow::Result<types::RiskLevel> {
    use types::RiskLevel;
    match s.to_lowercase().as_str() {
        "low" => Ok(RiskLevel::Low),
        "medium" => Ok(RiskLevel::Medium),
        "high" => Ok(RiskLevel::High),
        "critical" => Ok(RiskLevel::Critical),
        _ => Err(anyhow::anyhow!("Invalid severity level: {}", s)),
    }
}
