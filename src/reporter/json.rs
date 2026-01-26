use anyhow::Result;
use std::fs;
use std::path::Path;

use crate::types::AnalysisResult;

pub fn report(results: &[AnalysisResult], output: Option<&Path>, show_safe: bool) -> Result<()> {
    // Filter out safe files unless show_safe is true
    let filtered_results: Vec<&AnalysisResult> = if show_safe {
        results.iter().collect()
    } else {
        results.iter().filter(|r| !r.findings.is_empty()).collect()
    };

    let json = serde_json::to_string_pretty(&filtered_results)?;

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
