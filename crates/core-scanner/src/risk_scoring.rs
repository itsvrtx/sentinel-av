use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskVerdict {
    Clean,
    Suspicious,
    Malicious,
}

impl RiskVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskVerdict::Clean => "Clean",
            RiskVerdict::Suspicious => "Suspicious",
            RiskVerdict::Malicious => "Malicious",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSignal {
    pub code: String,
    pub weight: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAssessment {
    pub score: u32,
    pub verdict: RiskVerdict,
    pub allowlisted: bool,
    pub signals: Vec<RiskSignal>,
}

impl ThreatAssessment {
    /// Aggregates weighted signals into a deterministic [0..=100] Threat Confidence Score.
    /// High-confidence matches (YARA-X, Process Hollowing, Direct Syscall Unbacked Origin) override soft allowlist damping.
    pub fn evaluate(signals: Vec<RiskSignal>, allowlisted: bool) -> Self {
        let has_hard_exploit = signals.iter().any(|s| {
            matches!(
                s.code.as_str(),
                "YARA_MATCH"
                    | "DEOBFUSCATED_PAYLOAD_MATCH"
                    | "PROCESS_HOLLOWING"
                    | "INMEMORY_PE_OR_SHELLCODE"
                    | "DIRECT_SYSCALL_UNBACKED"
            )
        });

        if allowlisted && !has_hard_exploit {
            return Self {
                score: 0,
                verdict: RiskVerdict::Clean,
                allowlisted: true,
                signals,
            };
        }

        let raw_sum: u32 = signals.iter().map(|s| s.weight).sum();
        let score = raw_sum.min(100);
        let verdict = if score >= 70 {
            RiskVerdict::Malicious
        } else if score >= 35 {
            RiskVerdict::Suspicious
        } else {
            RiskVerdict::Clean
        };

        Self {
            score,
            verdict,
            allowlisted,
            signals,
        }
    }

    pub fn summary_strings(&self) -> Vec<String> {
        self.signals
            .iter()
            .map(|s| format!("[+{}] {}", s.weight, s.description))
            .collect()
    }
}

pub fn signal(code: &str, weight: u32, description: impl Into<String>) -> RiskSignal {
    RiskSignal {
        code: code.to_string(),
        weight,
        description: description.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weighted_risk_scoring_and_allowlist_guardrails() {
        // Multi-signal evasion chain -> Malicious
        let evasion_signals = vec![
            signal("PE_HIGH_ENTROPY", 25, "High Shannon entropy (7.6)"),
            signal("PE_RWX_SECTION", 20, "RWX section .packed"),
            signal("LOLBIN_PARENT_CHILD", 30, "winword.exe -> powershell.exe"),
        ];
        let res = ThreatAssessment::evaluate(evasion_signals, false);
        assert_eq!(res.score, 75);
        assert_eq!(res.verdict, RiskVerdict::Malicious);

        // Legitimate signed developer binary with single entropy/JIT signal -> Clean via allowlist
        let benign_signed = vec![signal("PE_HIGH_ENTROPY", 25, "High entropy compressed resource")];
        let res_signed = ThreatAssessment::evaluate(benign_signed, true);
        assert_eq!(res_signed.score, 0);
        assert_eq!(res_signed.verdict, RiskVerdict::Clean);

        // Even an allowlisted binary is caught if hard in-memory injection / YARA fires
        let hijacked_signed = vec![signal("PROCESS_HOLLOWING", 70, "Entry point divergence")];
        let res_hijacked = ThreatAssessment::evaluate(hijacked_signed, true);
        assert_eq!(res_hijacked.verdict, RiskVerdict::Malicious);
    }
}
