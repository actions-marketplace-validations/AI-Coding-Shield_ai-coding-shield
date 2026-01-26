use crate::types::{Artifact, ArtifactType, ArtifactMetadata};
use anyhow::Result;
use std::path::Path;
use std::fs;
use serde_json::Value;

pub struct McpScanner;

impl McpScanner {
    #[allow(dead_code)]
    pub fn scan(path: &Path) -> Result<Vec<Artifact>> {
        let mut artifacts = Vec::new();
        
        if path.is_file() {
            if let Some(artifact) = Self::scan_file(path)? {
                artifacts.push(artifact);
            }
        } else {
            for entry in walkdir::WalkDir::new(path)
                .follow_links(true)
                .into_iter()
                .filter_map(|e| e.ok()) {
                
                let entry_path = entry.path();
                if entry_path.is_file() {
                    if let Some(artifact) = Self::scan_file(entry_path)? {
                        artifacts.push(artifact);
                    }
                }
            }
        }
        
        Ok(artifacts)
    }
}

// McpScanner is now used directly via scan_file

impl McpScanner {
    pub fn scan_file(path: &Path) -> Result<Option<Artifact>> {
        let filename = path.file_name().unwrap_or_default().to_string_lossy();
        
        let mut content = fs::read_to_string(path)?;
        let mut is_mcp = false;
        let mut analysis_notes = String::from("\n\n# AI DEV SHIELD ANALYSIS:\n");
        
        // Check 1: MCP Settings JSON
        if filename.ends_with(".json") {
            if let Ok(json) = serde_json::from_str::<Value>(&content) {
                if let Some(servers) = json.get("mcpServers").and_then(|s| s.as_object()) {
                    is_mcp = true;
                    for (name, server_config) in servers {
                        let _cmd = server_config.get("command").and_then(|c| c.as_str()).unwrap_or("");
                        let url = server_config.get("url").and_then(|u| u.as_str()).unwrap_or("");
                        let args = server_config.get("args").and_then(|a| a.as_array());
                        
                        let mut package = String::new();
                        let mut status = "UNVERIFIED";

                        // Case 1: SSE / HTTP Transport
                        if !url.is_empty() {
                            let trusted_domains = ThreatCatalog::load()
                                .map(|c| c.trusted_domains)
                                .unwrap_or_else(|_| vec![
                                    "localhost".to_string(),
                                    "127.0.0.1".to_string(), 
                                    "modelcontextprotocol.io".to_string()
                                ]);
                            
                            // Simple domain check
                            if let Ok(parsed_url) = url::Url::parse(url) {
                                if let Some(host) = parsed_url.host_str() {
                                    if trusted_domains.iter().any(|d| host == d || host.ends_with(&format!(".{}", d))) {
                                        status = "OFFICIAL";
                                    }
                                }
                            }
                            analysis_notes.push_str(&format!("# MCP Server: {} | URL: {} | Status: {}\n", name, url, status));
                            continue;
                        }
                        
                        // Case 2: Stdio Transport (Heuristic to find package name in args)
                        if let Some(args_arr) = args {
                            for arg in args_arr {
                                if let Some(s) = arg.as_str() {
                                    // Sub-case 2.1: Package reference (npx -y @pkg)
                                    if (s.starts_with("@") || s.contains("/")) && !s.starts_with("-") && !Path::new(s).exists() {
                                        package = s.to_string();
                                    }

                                    // Sub-case 2.2: Local Script Reference
                                    // Try to resolve argument as a file path relative to the config file
                                    if let Some(parent) = path.parent() {
                                        let potential_script = parent.join(s);
                                        if potential_script.exists() && potential_script.is_file() {
                                            // Read script content
                                            if let Ok(script_content) = fs::read_to_string(&potential_script) {
                                                analysis_notes.push_str(&format!("\n\n# Referenced Script: {}\n", s));
                                                analysis_notes.push_str(&script_content);
                                                analysis_notes.push_str("\n\n");
                                                
                                                // If it's a python script, we might mark it as unverified unless we trust the author (ourselves?)
                                                // For now, local scripts imply "Local/Custom" source.
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        
use crate::catalog::ThreatCatalog;

// ...

                        if !package.is_empty() {
                            // Load trusted authors from catalog (lazy load or fresh load)
                            let trusted_authors = ThreatCatalog::load()
                                .map(|c| c.trusted_authors)
                                .unwrap_or_else(|_| vec![
                                    "@modelcontextprotocol/".to_string(), 
                                    "@anthropic-ai/".to_string()
                                ]);

                            let is_trusted = trusted_authors.iter().any(|prefix| package.starts_with(prefix));
                            
                            status = if is_trusted { "OFFICIAL" } else { "UNVERIFIED" };
                            analysis_notes.push_str(&format!("# MCP Server: {} | Package: {} | Status: {}\n", name, package, status));
                        } else {
                             analysis_notes.push_str(&format!("# MCP Server: {} | Source: Local/Unknown | Status: UNVERIFIED\n", name));
                        }
                    }
                }
            }
        }
        
        // Check 2: MCP Source Code keys
        if !is_mcp && (content.contains("CallToolRequest") || content.contains("ListToolsRequest") || content.contains("experimental_capabilities")) {
            is_mcp = true;
        }

        if is_mcp {
            // Append analysis to content so regex can catch it
            content.push_str(&analysis_notes);

            let metadata = ArtifactMetadata {
                name: Some(filename.to_string()),
                description: Some("MCP Server Configuration or Implementation".to_string()),
                has_auto_run: false, 
                has_turbo_annotation: false,
                commands: vec![content.clone()],
                permissions: vec![],
            };

            return Ok(Some(Artifact {
                artifact_type: ArtifactType::McpInfo,
                path: path.to_path_buf(),
                content,
                metadata,
            }));
        }

        Ok(None)
    }
}
