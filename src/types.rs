use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Type of artifact being scanned
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactType {
    Workflow,
    Skill,
    McpInfo,
    Rule,
    Mcp,
    Script,
}

/// A scanned artifact (workflow, skill, etc.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub artifact_type: ArtifactType,
    pub path: PathBuf,
    pub content: String,
    pub metadata: ArtifactMetadata,
}

/// Metadata extracted from artifact
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub has_auto_run: bool,
    pub has_turbo_annotation: bool,
    pub commands: Vec<String>,
    pub permissions: Vec<String>,
}

/// Risk level for findings
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl RiskLevel {
    pub fn as_str(&self) -> &str {
        match self {
            RiskLevel::Low => "LOW",
            RiskLevel::Medium => "MEDIUM",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }

    #[allow(dead_code)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "low" => Some(RiskLevel::Low),
            "medium" => Some(RiskLevel::Medium),
            "high" => Some(RiskLevel::High),
            "critical" => Some(RiskLevel::Critical),
            _ => None,
        }
    }
}

/// A security finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub artifact_path: PathBuf,
    pub threat_id: String,
    pub threat_name: String,
    pub risk_level: RiskLevel,
    pub risk_score: u8,
    pub line_number: Option<usize>,
    pub matched_pattern: String,
    pub description: String,
    pub recommendation: String,
    pub mitre_id: Option<String>,
    pub cwe_id: Option<String>,
    pub flags: Vec<String>,
}

/// Analysis result for an artifact
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub artifact: Artifact,
    pub findings: Vec<Finding>,
    pub overall_risk_score: u8,
    pub risk_level: RiskLevel,
}

impl AnalysisResult {
    pub fn new(artifact: Artifact) -> Self {
        Self {
            artifact,
            findings: Vec::new(),
            overall_risk_score: 0,
            risk_level: RiskLevel::Low,
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        self.overall_risk_score = self.overall_risk_score.saturating_add(finding.risk_score);
        self.risk_level = self.risk_level.max(finding.risk_level);
        self.findings.push(finding);
    }
}
