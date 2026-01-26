use anyhow::Result;
use gray_matter::Matter;
use gray_matter::engine::YAML;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

use crate::types::{Artifact, ArtifactType, ArtifactMetadata};

pub fn parse_skill(path: &Path) -> Result<Artifact> {
    let content = fs::read_to_string(path)?;
    
    // Parse frontmatter
    let matter = Matter::<YAML>::new();
    let parsed = matter.parse(&content);
    
    let mut metadata = ArtifactMetadata::default();
    
    // Extract metadata from frontmatter
    if let Some(data) = parsed.data {
        if let Ok(hashmap) = data.as_hashmap() {
            if let Some(name) = hashmap.get("name") {
                if let Ok(name_str) = name.as_string() {
                    metadata.name = Some(name_str);
                }
            }
            if let Some(description) = hashmap.get("description") {
                if let Ok(desc_str) = description.as_string() {
                    metadata.description = Some(desc_str);
                }
            }
        }
    }

    // Check for scripts directory
    if let Some(parent) = path.parent() {
        let scripts_dir = parent.join("scripts");
        if scripts_dir.exists() {
            // Scan scripts for commands
            for entry in WalkDir::new(&scripts_dir)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.path().is_file() {
                    if let Ok(script_content) = fs::read_to_string(entry.path()) {
                        // Add the entire script as a "command" to analyze
                        metadata.commands.push(script_content);
                    }
                }
            }
        }
    }

    Ok(Artifact {
        artifact_type: ArtifactType::Skill,
        path: path.to_path_buf(),
        content,
        metadata,
    })
}
