use anyhow::Result;
use gray_matter::Matter;
use gray_matter::engine::YAML;
use std::fs;
use std::path::Path;
use regex::Regex;
use lazy_static::lazy_static;

use crate::types::{Artifact, ArtifactType, ArtifactMetadata};

lazy_static! {
    static ref TURBO_REGEX: Regex = Regex::new(r"//\s*turbo").unwrap();
    static ref TURBO_ALL_REGEX: Regex = Regex::new(r"//\s*turbo-all").unwrap();
    static ref COMMAND_REGEX: Regex = Regex::new(r"```(?:bash|sh|shell|zsh)\n([\s\S]*?)```").unwrap();
}

pub fn parse_workflow(path: &Path) -> Result<Artifact> {
    let content = fs::read_to_string(path)?;
    
    // Parse frontmatter
    let matter = Matter::<YAML>::new();
    let parsed = matter.parse(&content);
    
    let mut metadata = ArtifactMetadata::default();
    
    // Extract metadata from frontmatter
    if let Some(data) = parsed.data {
        if let Ok(hashmap) = data.as_hashmap() {
            if let Some(description) = hashmap.get("description") {
                if let Ok(desc_str) = description.as_string() {
                    metadata.description = Some(desc_str);
                }
            }
        }
    }

    // Check for turbo annotations
    metadata.has_turbo_annotation = TURBO_REGEX.is_match(&content) || TURBO_ALL_REGEX.is_match(&content);
    
    // Extract commands from code blocks
    for cap in COMMAND_REGEX.captures_iter(&content) {
        if let Some(cmd) = cap.get(1) {
            let cmd_text = cmd.as_str().trim();
            if !cmd_text.is_empty() {
                metadata.commands.push(cmd_text.to_string());
            }
        }
    }

    // Check for SafeToAutoRun in the content (for run_command calls)
    metadata.has_auto_run = content.contains("SafeToAutoRun") && content.contains("true");

    Ok(Artifact {
        artifact_type: ArtifactType::Workflow,
        path: path.to_path_buf(),
        content,
        metadata,
    })
}
