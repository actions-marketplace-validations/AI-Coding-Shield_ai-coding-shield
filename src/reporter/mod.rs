mod terminal;
mod json;
mod html;

use anyhow::Result;
use std::path::Path;

use crate::types::AnalysisResult;

pub struct Reporter {
    format: ReportFormat,
}

enum ReportFormat {
    Terminal,
    Json,
    Html,
}

impl Reporter {
    pub fn new(format: &str) -> Self {
        let format = match format.to_lowercase().as_str() {
            "json" => ReportFormat::Json,
            "html" => ReportFormat::Html,
            _ => ReportFormat::Terminal,
        };

        Self { format }
    }

    pub fn report(&self, results: &[AnalysisResult], output: Option<&Path>) -> Result<()> {
        match self.format {
            ReportFormat::Terminal => terminal::report(results),
            ReportFormat::Json => json::report(results, output),
            ReportFormat::Html => html::report(results, output),
        }
    }
}
