use ai_coding_shield::scanner::Scanner;
use ai_coding_shield::analyzer::Analyzer;
use ai_coding_shield::catalog::ThreatCatalog;
use std::path::PathBuf;

async fn audit_category(category: &str) {
    let root = PathBuf::from("tests/fixtures/unit").join(category);
    
    if !root.exists() {
        println!("⚠️ Skipping {} (fixtures not found)", category);
        return;
    }

    let catalog = ThreatCatalog::load().expect("Failed to load generic catalog");
    let analyzer = Analyzer::new(catalog);
    let scanner = Scanner::new(root.clone());

    let artifacts = scanner.scan().expect("Scanning failed");
    let results = analyzer.analyze(&artifacts).await.expect("Analysis failed");

    let mut failures = Vec::new();
    let mut checked_count = 0;

    for result in results {
        let filename = result.artifact.path.file_name().unwrap().to_string_lossy();
        
        // Expected behavior based on filename
        let expect_threat = filename.contains("_unsafe");
        let expect_safe = filename.contains("_safe");

        if !expect_threat && !expect_safe {
            continue;
        }

        // Extract Rule ID from filename (e.g., CMD_001_unsafe.sh -> CMD_001)
        let parts: Vec<&str> = filename.split('_').collect();
        if parts.len() < 2 {
            continue; 
        }
        let rule_id = format!("{}_{}", parts[0], parts[1]);

        let has_finding = result.findings.iter().any(|f| f.threat_id == rule_id);
        checked_count += 1;

        if expect_threat && !has_finding {
            failures.push(format!("❌ FN: [{}] Expected to trigger {} but it was SAFE", filename, rule_id));
        } else if expect_safe && has_finding {
            failures.push(format!("❌ FP: [{}] Expected safe but triggered {}", filename, rule_id));
        }
    }

    if !failures.is_empty() {
        panic!("{} Security Failures:\n{}", category, failures.join("\n"));
    }
    
    if checked_count == 0 {
         println!("⚠️ Warning: No tests found for category {}", category);
    }
}

#[tokio::test] async fn test_cmd() { audit_category("CMD").await; }
#[tokio::test] async fn test_mcp() { audit_category("MCP").await; }
#[tokio::test] async fn test_pkg() { audit_category("PKG").await; }
#[tokio::test] async fn test_typo() { audit_category("TYPO").await; }
#[tokio::test] async fn test_exfil() { audit_category("EXFIL").await; }
#[tokio::test] async fn test_env() { audit_category("ENV").await; }
#[tokio::test] async fn test_net() { audit_category("NET").await; }
#[tokio::test] async fn test_cont() { audit_category("CONT").await; }
#[tokio::test] async fn test_obfs() { audit_category("OBFS").await; }
#[tokio::test] async fn test_pers() { audit_category("PERS").await; }
#[tokio::test] async fn test_file() { audit_category("FILE").await; }
#[tokio::test] async fn test_ai() { audit_category("AI").await; }
#[tokio::test] async fn test_web() { audit_category("WEB").await; }
#[tokio::test] async fn test_crypto() { audit_category("CRYPTO").await; }


#[tokio::test]
async fn test_integration() {
    let root = PathBuf::from("tests/fixtures/integration");
    let catalog = ThreatCatalog::load().expect("Failed to load catalog");
    let analyzer = Analyzer::new(catalog);
    let scanner = Scanner::new(root);

    let artifacts = scanner.scan().expect("Scanning failed");
    let results = analyzer.analyze(&artifacts).await.expect("Analysis failed");

    let total_findings: usize = results.iter().map(|r| r.findings.len()).sum();
    assert!(total_findings >= 3, "Integration test should have found at least 3 threats (MCP, Skill, Workflow). Found: {}", total_findings);
}
