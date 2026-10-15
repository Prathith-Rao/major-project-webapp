import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  BrainCircuit,
  LoaderCircle,
  ShieldQuestion,
  Sparkles,
} from "lucide-react";
import {
  interpretDetection,
  type InterpretationResponse,
  type InterpretationSource,
} from "../api/interpretation";

interface AIInterpretationPanelProps {
  source: InterpretationSource;
  payload: Record<string, unknown>;
}

function formatPercentage(value?: number): string {
  return typeof value === "number" && Number.isFinite(value)
    ? `${(value * 100).toFixed(2)}%`
    : "—";
}

function formatVariance(value?: number): string {
  return typeof value === "number" && Number.isFinite(value)
    ? value.toFixed(6)
    : "—";
}

export default function AIInterpretationPanel({
  source,
  payload,
}: AIInterpretationPanelProps) {
  const [interpretation, setInterpretation] =
    useState<InterpretationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  // Cancel the pending client request when a new detector sample replaces
  // this panel. The backend may already have sent a billable Gemini request.
  useEffect(() => {
    return () => controllerRef.current?.abort();
  }, []);

  async function explain() {
    if (loading) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    setInterpretation(null);
    setError(null);

    try {
      const response = await interpretDetection(source, payload, controller.signal);
      if (!controller.signal.aborted) setInterpretation(response);
    } catch (caughtError) {
      if (!controller.signal.aborted) {
        setError(
          caughtError instanceof Error
            ? caughtError.message
            : "Could not generate the AI interpretation.",
        );
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  const explanation = interpretation?.ai_explanation;
  const cwe = source === "network" ? interpretation?.cwe_analysis : null;
  const scores = Object.entries(cwe?.class_probabilities ?? {}).sort(
    (a, b) => b[1] - a[1],
  );
  const statisticallyUncertain =
    cwe?.classification_status === "highly_uncertain" ||
    cwe?.statistically_highly_uncertain === true;

  return (
    <section className="mt-7 rounded-2xl border border-teal-400/15 bg-teal-400/[0.035] p-4 sm:p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-sm font-semibold text-teal-300">
            <BrainCircuit size={17} />
            AI security interpretation
          </div>
          <p className="mt-1 text-xs leading-5 text-zinc-500">
            Gemini explanation{source === "network" ? " + experimental DistilBERT CWE analysis" : ""}.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void explain()}
          disabled={loading}
          className="inline-flex items-center justify-center gap-2 rounded-xl border border-teal-300/30 bg-teal-400 px-4 py-2.5 text-sm font-semibold text-[#07100f] transition hover:bg-teal-300 disabled:cursor-wait disabled:opacity-60"
        >
          {loading ? (
            <><LoaderCircle size={16} className="animate-spin" /> Analyzing…</>
          ) : (
            <><Sparkles size={16} /> {interpretation ? "Regenerate explanation" : "Explain with AI"}</>
          )}
        </button>
      </div>

      {!interpretation && !error && !loading && (
        <p className="mt-4 text-xs leading-5 text-zinc-500">
          This optional action calls the Gemini API. The original detector result above is unchanged.
        </p>
      )}
      {loading && (
        <p role="status" className="mt-4 flex items-center gap-2 text-sm text-zinc-400">
          <LoaderCircle size={15} className="animate-spin" /> Generating a grounded explanation…
        </p>
      )}
      {error && (
        <div role="alert" className="mt-4 flex items-start gap-2 rounded-xl border border-red-400/20 bg-red-400/[0.05] p-3 text-sm text-red-300">
          <AlertTriangle size={17} className="mt-0.5 shrink-0" /> {error}
        </div>
      )}

      {explanation && (
        <div className="mt-5 space-y-5 border-t border-white/[0.08] pt-5">
          <div>
            <h4 className="text-sm font-semibold text-zinc-200">Plain-language interpretation</h4>
            <p className="mt-2 whitespace-pre-line text-sm leading-6 text-zinc-400">
              {explanation.plain_language_explanation}
            </p>
          </div>

          {explanation.observed_signals.length > 0 && (
            <div>
              <h4 className="text-sm font-medium text-zinc-300">Evidence discussed</h4>
              <ul className="mt-2 list-disc space-y-2 pl-5 text-xs leading-5 text-zinc-400">
                {explanation.observed_signals.map((signal, index) => (
                  <li key={`${index}-${signal.slice(0, 20)}`}>{signal}</li>
                ))}
              </ul>
            </div>
          )}

          {explanation.limitations.length > 0 && (
            <div className="rounded-xl border border-amber-400/10 bg-amber-400/[0.035] p-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                <ShieldQuestion size={15} /> Interpretation limits
              </div>
              <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs leading-5 text-zinc-400">
                {explanation.limitations.map((limit, index) => (
                  <li key={`${index}-${limit.slice(0, 20)}`}>{limit}</li>
                ))}
              </ul>
            </div>
          )}

          {source === "network" && cwe && (
            <div className="border-t border-white/[0.08] pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-zinc-200">
                  Experimental CWE classification
                </h4>
                <span className={`rounded-full border px-2.5 py-1 text-xs font-medium ${
                  statisticallyUncertain
                    ? "border-amber-400/25 bg-amber-400/[0.06] text-amber-300"
                    : "border-white/10 bg-white/[0.04] text-zinc-300"
                }`}>
                  {statisticallyUncertain ? "Highly uncertain" : "Candidate — unverified"}
                </span>
              </div>

              {cwe.candidate_cwe && (
                <div className="mt-4 grid gap-3 sm:grid-cols-3">
                  <div className="rounded-xl border border-white/[0.07] bg-black/10 p-3">
                    <p className="text-xs text-zinc-500">Candidate label</p>
                    <p className="mt-1 font-semibold text-zinc-200">{cwe.candidate_cwe}</p>
                  </div>
                  <div className="rounded-xl border border-white/[0.07] bg-black/10 p-3">
                    <p className="text-xs text-zinc-500">Mean class confidence</p>
                    <p className="mt-1 font-semibold text-zinc-200">{formatPercentage(cwe.confidence)}</p>
                  </div>
                  <div className="rounded-xl border border-white/[0.07] bg-black/10 p-3">
                    <p className="text-xs text-zinc-500">MC Dropout variance</p>
                    <p className="mt-1 font-mono text-sm text-zinc-200">{formatVariance(cwe.prediction_variance)}</p>
                  </div>
                </div>
              )}

              {scores.length > 0 && (
                <div className="mt-5">
                  <p className="text-xs font-medium text-zinc-400">
                    Model class probabilities ({cwe.monte_carlo_passes ?? 30} dropout passes)
                  </p>
                  <div className="mt-3 space-y-2.5">
                    {scores.map(([label, probability]) => (
                      <div key={label} className="flex items-center gap-3">
                        <span className="w-16 shrink-0 text-xs text-zinc-400">{label}</span>
                        <div className="h-2 min-w-0 flex-1 overflow-hidden rounded-full bg-white/[0.07]">
                          <div
                            className="h-full rounded-full bg-teal-400/70"
                            style={{ width: `${Math.max(0, Math.min(100, probability * 100))}%` }}
                          />
                        </div>
                        <span className="w-16 shrink-0 text-right font-mono text-xs text-zinc-400">
                          {formatPercentage(probability)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <p className="mt-4 text-xs leading-5 text-amber-200/80">
                {cwe.evidence_sufficiency ||
                  "Network-flow statistics do not establish which software weakness, if any, was exploited."}
              </p>
              {cwe.reason && <p className="mt-2 text-xs text-zinc-400">{cwe.reason}</p>}
              {cwe.interpretation_warning && (
                <p className="mt-2 text-xs leading-5 text-zinc-500">
                  {cwe.interpretation_warning}
                </p>
              )}
              {explanation.cwe_input_description && (
                <details className="mt-4 rounded-xl border border-white/[0.06] bg-black/10 p-3">
                  <summary className="cursor-pointer text-xs font-medium text-zinc-400">
                    Show description passed to DistilBERT
                  </summary>
                  <p className="mt-3 whitespace-pre-line text-xs leading-5 text-zinc-500">
                    {cwe.model_input_description || explanation.cwe_input_description}
                  </p>
                </details>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
