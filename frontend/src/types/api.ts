export interface EmailFeatureContribution {
  feature: string;
  source: string;
  value: number;
  contribution: number;
}

export interface EmailExplanation {
  method: string;
  top_features: EmailFeatureContribution[];
}

export interface EmailAnalysisRequest {
  subject: string;
  body: string;
}

export interface EmailAnalysisResponse {
  detector: "email";
  prediction: "legitimate" | "phishing";
  malicious: boolean;
  phishing_probability: number;
  threshold: number;
  model: string;
  feature_mode: string;
  explanation: EmailExplanation;
  warning: string;
}
export interface URLAnalysisRequest {
  url: string;
}

export interface URLMLAssessment {
  prediction: "benign" | "malicious";
  malicious: boolean;
  malicious_probability: number;
  threshold: number;
  model: string;
}

export interface URLReputationAssessment {
  domain: string;
  listed: boolean;
  rank: number | null;
  tier:
    | "very_high_reputation"
    | "high_reputation"
    | "unlisted";
  source: string;
}

export interface URLStructuralFlags {
  hostname_is_ip: boolean;
  hostname_has_punycode: boolean;
  has_userinfo: boolean;
  nonstandard_port: boolean;
  encoded_separator: boolean;
  at_symbol: boolean;
}

export interface URLFinalAssessment {
  risk_level: "low" | "medium" | "high";
  verdict:
    | "low_risk"
    | "benign"
    | "review"
    | "malicious";
  decision_basis: string;
  model_disagreement: boolean;
  explanation: string;
}

export interface URLAnalysisResponse {
  detector: "url";
  feature_count: number;
  registrable_domain: string;
  ml: URLMLAssessment;
  reputation: URLReputationAssessment;
  structural_flags: URLStructuralFlags;
  final_assessment: URLFinalAssessment;
  warning: string;
}
export interface NetworkFeatureContribution {
  feature: string;
  value: number;
  contribution: number;
  direction: "attack" | "benign";
}

export interface NetworkExplanation {
  method: string;
  top_features: NetworkFeatureContribution[];
}

export interface NetworkAnalysisRequest {
  features: Record<string, number>;
}

export interface NetworkAnalysisResponse {
  detector: "network";
  prediction: "benign" | "attack";
  malicious: boolean;
  attack_probability: number;
  threshold: number;
  model: string;
  feature_count: number;
  explanation: NetworkExplanation;
  warning: string;
}

export interface NetworkDemoExpectedOutput {
  probability: number;
  prediction: "benign" | "attack";
  xai_reconstructed_probability: number;
  xai_reconstruction_error: number;
}

export interface NetworkDemoSample {
  expected_label: "benign" | "attack";
  source_part: string;
  source_index: string;
  original_label: string;
  expected_model_output: NetworkDemoExpectedOutput;
  features: Record<string, number>;
}

export interface NetworkDemoSamplesResponse {
  known_benign: NetworkDemoSample;
  known_attack: NetworkDemoSample;
}

export interface NetworkBatchRowResult {
  row_number: number;
  prediction: "benign" | "attack";
  malicious: boolean;
  attack_probability: number;
}

export interface NetworkBatchResponse {
  detector: "network";
  rows_received: number;
  benign_count: number;
  attack_count: number;
  attack_rate: number;
  threshold: number;
  model: string;
  ignored_columns: string[];
  results: NetworkBatchRowResult[];
}