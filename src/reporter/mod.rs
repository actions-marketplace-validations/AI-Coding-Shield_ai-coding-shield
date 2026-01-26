mod terminal;
mod json;
mod html;

use anyhow::Result;
use std::path::Path;

use crate::types::AnalysisResult;

pub struct Reporter {
    format: ReportFormat,
    show_safe: bool,
}

enum ReportFormat {
    Terminal,
    Json,
    Html,
}

impl Reporter {
    pub fn new(format: &str, show_safe: bool) -> Self {
        let format = match format.to_lowercase().as_str() {
            "json" => ReportFormat::Json,
            "html" => ReportFormat::Html,
            _ => ReportFormat::Terminal,
        };

        Self { format, show_safe }
    }

    pub fn report(&self, results: &[AnalysisResult], output: Option<&Path>) -> Result<()> {
        match self.format {
            ReportFormat::Terminal => terminal::report(results, self.show_safe),
            ReportFormat::Json => json::report(results, output, self.show_safe),
            ReportFormat::Html => html::report(results, output, self.show_safe),
        }
    }
}
