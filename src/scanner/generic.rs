use anyhow::Result;
use std::fs;
use std::path::Path;
use crate::types::{Artifact, ArtifactMetadata, ArtifactType};

pub fn parse_generic_file(path: &Path) -> Result<Artifact> {
    let content = fs::read_to_string(path)?;
    
    Ok(Artifact {
        artifact_type: ArtifactType::Script,
        path: path.to_path_buf(),
        content: content.clone(),
        metadata: ArtifactMetadata {
            name: path.file_name().map(|n| n.to_string_lossy().to_string()),
            description: None,
            has_auto_run: false,
            has_turbo_annotation: false,
            commands: content.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            permissions: Vec::new(),
        },
    })
}
