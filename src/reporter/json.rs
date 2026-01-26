use anyhow::Result;
use std::fs;
use std::path::Path;

use crate::types::AnalysisResult;

pub fn report(results: &[AnalysisResult], output: Option<&Path>) -> Result<()> {
    let json = serde_json::to_string_pretty(results)?;

    match output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, json)?;
            println!("✅ Report saved to: {}", path.display());
        }
        None => {
            println!("{}", json);
        }
    }

    Ok(())
}
