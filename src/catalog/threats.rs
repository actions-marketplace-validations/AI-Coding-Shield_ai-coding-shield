use serde::{Deserialize, Serialize};
use crate::types::RiskLevel;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatCategory {
    pub id: String,
    pub name: String,
    pub mitre_id: Option<String>,
    pub cwe_id: Option<String>,
    pub rules: Vec<ThreatRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatRule {
    pub id: String,
    pub pattern: String,
    pub severity: RiskLevel,
    pub description: String,
    pub examples: Vec<String>,
    pub remediation: String,
    pub references: Vec<String>,
    #[serde(default)]
    pub false_positives: Vec<String>,
    #[serde(default)]
    pub context_escalators: Vec<ContextEscalator>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextEscalator {
    pub condition: String,
    pub escalate_by: u8,
    pub reason: String,
}

impl ThreatRule {
    /// Calculate risk score based on base severity and context
    pub fn calculate_score(&self, has_auto_run: bool, has_network: bool) -> u8 {
        let base_score = match self.severity {
            RiskLevel::Low => 10,
            RiskLevel::Medium => 30,
            RiskLevel::High => 60,
            RiskLevel::Critical => 90,
        };

        let mut score: u8 = base_score;

        // Apply context escalators
        for escalator in &self.context_escalators {
            let should_escalate = match escalator.condition.as_str() {
                "has_auto_run" => has_auto_run,
                "has_network" => has_network,
                _ => false,
            };

            if should_escalate {
                score = score.saturating_add(escalator.escalate_by);
            }
        }

        score.min(100)
    }
}
