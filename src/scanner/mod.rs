mod workflow;
mod skill;
mod mcp;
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

        // Workflows: .agent/workflows/*.md
        if path_str.contains("workflows") && path.extension().map_or(false, |e| e == "md") {
            return Ok(Some(workflow::parse_workflow(path)?));
        }

        // Skills: .agent/skills/*/SKILL.md
        if path_str.contains("skills") && path.file_name().map_or(false, |n| n == "SKILL.md") {
            return Ok(Some(skill::parse_skill(path)?));
        }

        // Rules: .agent/rules/*.md (if they exist)
        if path_str.contains("rules") && path.extension().map_or(false, |e| e == "md") {
            // For now, treat rules similar to workflows
            return Ok(Some(workflow::parse_workflow(path)?));
        }

        // MCP configs: Could be in various locations
        // TODO: Implement MCP detection
        if path_str.contains("mcp") && path.extension().map_or(false, |e| e == "json") {
            return Ok(Some(mcp::parse_mcp_config(path)?));
        }

        Ok(None)
    }
}
