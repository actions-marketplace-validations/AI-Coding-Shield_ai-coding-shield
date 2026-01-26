mod workflow;
mod skill;
mod mcp;
mod generic;
pub mod vuln_db; // Public for analyzer usage

use anyhow::Result;
use std::path::PathBuf;
use walkdir::WalkDir;

use crate::types::Artifact;

pub struct Scanner {
    root_path: PathBuf,
}

impl Scanner {
    pub fn new(root_path: PathBuf) -> Self {
        Self { root_path }
    }

    pub fn scan(&self) -> Result<Vec<Artifact>> {
        let mut artifacts = Vec::new();

        for entry in WalkDir::new(&self.root_path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();

            // Skip directories
            if !path.is_file() {
                continue;
            }

            // Detect artifact type by path patterns
            if let Some(artifact) = self.detect_and_parse(path)? {
                artifacts.push(artifact);
            }
        }

        Ok(artifacts)
    }

    fn detect_and_parse(&self, path: &std::path::Path) -> Result<Option<Artifact>> {
        let path_str = path.to_string_lossy();
        let ext = path.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();

        // Workflows: .agent/workflows/*.md
        if path_str.contains("workflows") && ext == "md" {
            return Ok(Some(workflow::parse_workflow(path)?));
        }

        // Skills: .agent/skills/*/SKILL.md
        if path_str.contains("skills") && path.file_name().map_or(false, |n| n == "SKILL.md") {
            return Ok(Some(skill::parse_skill(path)?));
        }

        // Rules: .agent/rules/*.md (if they exist)
        if path_str.contains("rules") && ext == "md" {
            return Ok(Some(workflow::parse_workflow(path)?));
        }

        // MCP configs: mcp.json or similar
        if path_str.to_lowercase().contains("mcp") && ext == "json" {
             // Try to parse using McpScanner logic which handles various formats
             if let Some(artifact) = mcp::McpScanner::scan_file(path)? {
                 return Ok(Some(artifact));
             }
        }
        
        // Generic Scripts (Phase 6 support): .sh, .py, .js, .ts, .rs, .go, .java, .txt, .pem
        // We match against known extensions for our test fixtures/common scripts
        let script_exts = ["sh", "bash", "py", "js", "ts", "rs", "go", "java", "pl", "rb", "php", "txt", "pem", "json"];
        if script_exts.contains(&ext.as_str()) {
             // Avoid parsing MCP JSONs twice if they fell through
             if ext == "json" && path_str.contains("mcp") {
                 // Already handled or ignored above
             } else {
                 return Ok(Some(generic::parse_generic_file(path)?));
             }
        }

        Ok(None)
    }
}
