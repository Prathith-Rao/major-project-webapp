/** API client for opt-in Gemini interpretation and network-only DistilBERT. */
export type InterpretationSource = "email" | "url" | "network";

export interface AIExplanation {
  plain_language_explanation: string;
  observed_signals: string[];
  limitations: string[];
  cwe_input_description: string;
}

export interface CWEAnalysis {
  candidate_cwe?: string;
  confidence?: number;
  prediction_variance?: number;
  class_probabilities?: Record<string, number>;
  monte_carlo_passes?: number;
  low_confidence?: boolean;
  high_variance?: boolean;
  statistically_highly_uncertain?: boolean;
  classification_status?: string;
  display_classification?: string;
  evidence_sufficiency?: string;
  interpretation_warning?: string;
  validated_for_network_summaries?: boolean;
  model_input_description?: string;
  reason?: string;
}

export interface InterpretationResponse {
  source: InterpretationSource;
  detector_result: Record<string, unknown>;
  ai_explanation: AIExplanation;
  cwe_analysis: CWEAnalysis | null;
}

// Reuse your Vite API URL setting if already configured; otherwise
// use the local FastAPI address specified in the project README.
const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_API_URL ||
  "http://127.0.0.1:8000"
).replace(/\/$/, "");

export async function interpretDetection(
  source: InterpretationSource,
  payload: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<InterpretationResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/interpret/${source}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    },
  );

  if (!response.ok) {
    if (response.status === 429) {
      throw new Error("Interpretation service rate limit reached. Please try again later.");
    }
    if (response.status === 422) {
      throw new Error("The interpretation endpoint rejected the input format.");
    }
    if (response.status === 502) {
      throw new Error(
        "AI interpretation is unavailable. Check the Gemini key, model access, quota, and backend logs.",
      );
    }
    throw new Error(`Interpretation request failed (HTTP ${response.status}).`);
  }

  const data: unknown = await response.json();
  if (
    !data ||
    typeof data !== "object" ||
    !("ai_explanation" in data) ||
    !data.ai_explanation
  ) {
    throw new Error("The backend returned an incomplete AI interpretation.");
  }

  return data as InterpretationResponse;
}
