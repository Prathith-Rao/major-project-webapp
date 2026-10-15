import { useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Globe2,
  Link2,
  LoaderCircle,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  AnimatePresence,
  motion,
} from "motion/react";
import { analyzeURL } from "../api/client";
import AIInterpretationPanel from "./AIInterpretationPanel";
import type {
  URLAnalysisResponse,
} from "../types/api";
const benignExample =
  "https://google.com";
const suspiciousExample =
  "http://secure-login-account-verify.example.xyz/update/password?session=928374";
const deceptiveExample =
  "http://google.com@evil-example.xyz/login";
function percent(
  value: number,
): string {
  return `${(value * 100).toFixed(2)}%`;
}
function verdictLabel(
  value: string,
): string {
  switch (value) {
    case "low_risk":
      return "Low risk";
    case "benign":
      return "Benign";
    case "review":
      return "Review";
    case "malicious":
      return "Malicious";
    default:
      return value;
  }
}
export default function URLAnalyzer() {
  const [url, setUrl] =
    useState("");
  const [result, setResult] =
    useState<URLAnalysisResponse | null>(
      null,
    );
  const [loading, setLoading] =
    useState(false);
  const [error, setError] =
    useState<string | null>(null);

  // Keep the exact URL associated with the displayed model result.
  const [analysisPayload, setAnalysisPayload] = useState<{
    url: string;
  } | null>(null);
  const [completedAnalysisId, setCompletedAnalysisId] = useState(0);
  const requestVersion = useRef(0);

  function clearPreviousAnalysis() {
    requestVersion.current += 1;
    setResult(null);
    setAnalysisPayload(null);
    setError(null);
    setLoading(false);
  }

  function updateURL(value: string) {
    setUrl(value);
    clearPreviousAnalysis();
  }
  function loadExample(
    value: string,
  ) {
    setUrl(value);
    clearPreviousAnalysis();
  }
  async function handleSubmit(
    event: React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();
    if (!url.trim()) {
      setError(
        "Enter a URL before running analysis.",
      );
      return;
    }
    const submittedPayload = { url: url.trim() };
    const currentRequest = ++requestVersion.current;
    setLoading(true);
    setError(null);
    setResult(null);
    setAnalysisPayload(null);
    try {
      const response = await analyzeURL(submittedPayload);
      if (requestVersion.current !== currentRequest) return;
      setResult(response);
      setAnalysisPayload(submittedPayload);
      setCompletedAnalysisId(currentRequest);
    } catch (caughtError) {
      if (requestVersion.current !== currentRequest) return;
      setResult(null);
      setError(
        caughtError instanceof Error
          ? caughtError.message
          : "URL analysis failed.",
      );
    } finally {
      if (requestVersion.current === currentRequest) {
        setLoading(false);
      }
    }
  }
  const riskColor =
    result?.final_assessment.risk_level ===
    "high"
      ? "text-red-300"
      : result?.final_assessment
            .risk_level === "medium"
        ? "text-amber-300"
        : "text-emerald-300";
  return (
    <div className="grid gap-6 lg:grid-cols-[1.05fr_0.95fr]">
      {/* INPUT */}
      <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        <div className="flex items-center gap-2 text-sm font-medium text-teal-300">
          <Link2 size={16} />
          URL inspection
        </div>
        <h2 className="mt-2 text-xl font-semibold text-zinc-100">
          Analyze a web address
        </h2>
        <p className="mt-1 max-w-lg text-sm leading-6 text-zinc-500">
          Combines the frozen 49-feature Random
          Forest detector with independent domain
          reputation context.
        </p>
        <div className="mt-6 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() =>
              loadExample(
                benignExample,
              )
            }
            className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs text-zinc-400 transition hover:bg-white/[0.06] hover:text-zinc-200"
          >
            Known domain
          </button>
          <button
            type="button"
            onClick={() =>
              loadExample(
                suspiciousExample,
              )
            }
            className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs text-zinc-400 transition hover:bg-white/[0.06] hover:text-zinc-200"
          >
            Suspicious URL
          </button>
          <button
            type="button"
            onClick={() =>
              loadExample(
                deceptiveExample,
              )
            }
            className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs text-zinc-400 transition hover:bg-white/[0.06] hover:text-zinc-200"
          >
            Deceptive host
          </button>
        </div>
        <form
          onSubmit={handleSubmit}
          className="mt-6"
        >
          <label
            htmlFor="url-input"
            className="mb-2 block text-xs font-medium uppercase tracking-[0.12em] text-zinc-500"
          >
            URL
          </label>
          <textarea
            id="url-input"
            value={url}
            onChange={(event) =>
              updateURL(event.target.value)
            }
            rows={5}
            placeholder="https://example.com/login"
            className="w-full resize-none rounded-xl border border-white/10 bg-black/20 px-4 py-3 font-mono text-sm leading-6 text-zinc-100 outline-none transition placeholder:text-zinc-700 focus:border-teal-400/40 focus:ring-2 focus:ring-teal-400/10"
          />
          <AnimatePresence>
            {error && (
              <motion.div
                initial={{
                  opacity: 0,
                  y: -4,
                }}
                animate={{
                  opacity: 1,
                  y: 0,
                }}
                exit={{
                  opacity: 0,
                }}
                className="mt-4 flex gap-2 rounded-xl border border-red-400/20 bg-red-400/[0.06] px-4 py-3 text-sm text-red-300"
              >
                <AlertTriangle size={17} />
                {error}
              </motion.div>
            )}
          </AnimatePresence>
          <button
            type="submit"
            disabled={loading}
            className="mt-5 flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 px-5 py-3 text-sm font-semibold text-[#07100f] transition hover:bg-teal-300 disabled:opacity-60"
          >
            {loading ? (
              <>
                <LoaderCircle
                  size={17}
                  className="animate-spin"
                />
                Analyzing
              </>
            ) : (
              <>
                <Search size={17} />
                Analyze URL
              </>
            )}
          </button>
        </form>
      </section>
      {/* RESULT */}
      <section className="min-h-[540px] rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        {!result && !loading && (
          <div className="flex h-full min-h-[480px] flex-col items-center justify-center text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-white/10 bg-white/[0.03]">
              <Globe2
                size={21}
                className="text-zinc-500"
              />
            </div>
            <h3 className="mt-4 font-medium text-zinc-300">
              Awaiting URL
            </h3>
            <p className="mt-2 max-w-xs text-sm leading-6 text-zinc-600">
              Submit a URL to compare the ML detector
              with domain reputation and structural
              security signals.
            </p>
          </div>
        )}
        {loading && (
          <div className="space-y-4">
            <div className="h-8 w-36 animate-pulse rounded bg-white/[0.05]" />
            <div className="h-28 animate-pulse rounded-2xl bg-white/[0.04]" />
            <div className="h-28 animate-pulse rounded-2xl bg-white/[0.04]" />
            <div className="h-28 animate-pulse rounded-2xl bg-white/[0.04]" />
          </div>
        )}
        {result && !loading && (
          <motion.div
            initial={{
              opacity: 0,
              y: 8,
            }}
            animate={{
              opacity: 1,
              y: 0,
            }}
          >
            {/* FINAL ASSESSMENT */}
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="text-xs uppercase tracking-[0.14em] text-zinc-600">
                  Final assessment
                </p>
                <div className="mt-2 flex items-center gap-2">
                  {result.final_assessment
                    .risk_level === "high" ? (
                    <ShieldAlert
                      size={22}
                      className="text-red-400"
                    />
                  ) : (
                    <ShieldCheck
                      size={22}
                      className={riskColor}
                    />
                  )}
                  <h2
                    className={`text-2xl font-semibold ${riskColor}`}
                  >
                    {verdictLabel(
                      result.final_assessment
                        .verdict,
                    )}
                  </h2>
                </div>
              </div>
              {result.final_assessment
                .model_disagreement && (
                <div className="rounded-full border border-amber-400/20 bg-amber-400/[0.06] px-3 py-1 text-xs text-amber-300">
                  Model disagreement
                </div>
              )}
            </div>
            <p className="mt-4 text-sm leading-6 text-zinc-500">
              {
                result.final_assessment
                  .explanation
              }
            </p>
            {/* ML */}
            <div className="mt-7 rounded-xl border border-white/[0.07] bg-black/15 p-4">
              <div className="flex justify-between">
                <div>
                  <p className="text-xs text-zinc-600">
                    Raw ML detector
                  </p>
                  <p
                    className={`mt-1 text-lg font-medium ${
                      result.ml.malicious
                        ? "text-red-300"
                        : "text-emerald-300"
                    }`}
                  >
                    {result.ml.prediction}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-zinc-600">
                    Malicious probability
                  </p>
                  <p className="mt-1 font-mono text-lg text-zinc-200">
                    {percent(
                      result.ml
                        .malicious_probability,
                    )}
                  </p>
                </div>
              </div>
              <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                <motion.div
                  initial={{
                    width: 0,
                  }}
                  animate={{
                    width: `${result.ml.malicious_probability * 100}%`,
                  }}
                  className={`h-full ${
                    result.ml.malicious
                      ? "bg-red-400"
                      : "bg-emerald-400"
                  }`}
                />
              </div>
            </div>
            {/* REPUTATION */}
            <div className="mt-3 rounded-xl border border-white/[0.07] bg-black/15 p-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <p className="text-xs text-zinc-600">
                    Domain reputation
                  </p>
                  <p className="mt-1 font-medium text-zinc-200">
                    {
                      result.registrable_domain
                    }
                  </p>
                </div>
                {result.reputation.listed ? (
                  <div className="flex items-center gap-1.5 text-sm text-emerald-300">
                    <CheckCircle2 size={16} />
                    Ranked
                  </div>
                ) : (
                  <div className="flex items-center gap-1.5 text-sm text-zinc-500">
                    <AlertTriangle size={16} />
                    Unlisted
                  </div>
                )}
              </div>
              {result.reputation.rank !==
                null && (
                <p className="mt-3 text-sm text-zinc-500">
                  Tranco rank{" "}
                  <span className="font-mono text-zinc-300">
                    #
                    {
                      result.reputation
                        .rank
                    }
                  </span>
                </p>
              )}
            </div>
            {/* STRUCTURAL FLAGS */}
            <div className="mt-6">
              <h3 className="text-sm font-medium text-zinc-300">
                Structural signals
              </h3>
              <div className="mt-3 grid grid-cols-2 gap-2">
                {Object.entries(
                  result.structural_flags,
                ).map(
                  ([name, active]) => (
                    <div
                      key={name}
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        active
                          ? "border-red-400/20 bg-red-400/[0.05] text-red-300"
                          : "border-white/[0.06] bg-black/10 text-zinc-600"
                      }`}
                    >
                      {name.replaceAll(
                        "_",
                        " ",
                      )}
                    </div>
                  ),
                )}
              </div>
            </div>
            <div className="mt-6 border-t border-white/[0.06] pt-4 text-xs leading-5 text-zinc-600">
              {result.warning}
            </div>
            {analysisPayload && (
              <AIInterpretationPanel
                key={`url-${completedAnalysisId}`}
                source="url"
                payload={analysisPayload}
              />
            )}
          </motion.div>
        )}
      </section>
    </div>
  );
}
