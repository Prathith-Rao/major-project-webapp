import { useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  Mail,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { analyzeEmail } from "../api/client";
import AIInterpretationPanel from "./AIInterpretationPanel";
import type {
  EmailAnalysisResponse,
} from "../types/api";
const benignExample = {
  subject: "Project meeting tomorrow",
  body:
    "Hi team, our project meeting is scheduled for tomorrow at 10 AM in the lab. Please bring the latest report. Thanks.",
};
const phishingExample = {
  subject: "URGENT: Verify your account immediately",
  body:
    "Your account has been temporarily suspended. Verify your password and account information immediately to prevent permanent closure. Click the link below and confirm your details.",
};
function formatPercent(
  value: number,
): string {
  return `${(value * 100).toFixed(2)}%`;
}
function sourceLabel(
  source: string,
): string {
  switch (source) {
    case "subject_word":
      return "Subject";
    case "body_word":
      return "Body";
    case "body_character":
      return "Body pattern";
    default:
      return source;
  }
}
export default function EmailAnalyzer() {
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [result, setResult] =
    useState<EmailAnalysisResponse | null>(null);
  const [loading, setLoading] =
    useState(false);
  const [error, setError] =
    useState<string | null>(null);

  // A frozen copy of the inputs that produced the visible detector result.
  // The AI panel must never interpret a different/edited email.
  const [analysisPayload, setAnalysisPayload] = useState<{
    subject: string;
    body: string;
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

  function updateSubject(value: string) {
    setSubject(value);
    clearPreviousAnalysis();
  }

  function updateBody(value: string) {
    setBody(value);
    clearPreviousAnalysis();
  }
  function loadExample(
    type: "benign" | "phishing",
  ) {
    const example =
      type === "benign"
        ? benignExample
        : phishingExample;
    setSubject(example.subject);
    setBody(example.body);
    clearPreviousAnalysis();
  }
  async function handleSubmit(
    event: React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();
    if (!body.trim()) {
      setError(
        "Enter an email body before running analysis.",
      );
      return;
    }
    const submittedPayload = { subject, body };
    const currentRequest = ++requestVersion.current;
    setLoading(true);
    setError(null);
    setResult(null);
    setAnalysisPayload(null);
    try {
      const response = await analyzeEmail(submittedPayload);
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
          : "Email analysis failed.",
      );
    } finally {
      if (requestVersion.current === currentRequest) {
        setLoading(false);
      }
    }
  }
  return (
    <div className="grid gap-6 lg:grid-cols-[1.05fr_0.95fr]">
      {/* INPUT PANEL */}
      <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        <div className="mb-6 flex items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-sm font-medium text-teal-300">
              <Mail size={16} />
              Email inspection
            </div>
            <h2 className="mt-2 text-xl font-semibold tracking-tight text-zinc-100">
              Analyze message content
            </h2>
            <p className="mt-1 max-w-lg text-sm leading-6 text-zinc-500">
              The email is evaluated by the frozen
              TF-IDF and Logistic Regression research
              pipeline.
            </p>
          </div>
        </div>
        <div className="mb-5 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() =>
              loadExample("benign")
            }
            className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs font-medium text-zinc-400 transition hover:border-white/20 hover:bg-white/[0.06] hover:text-zinc-200"
          >
            Load benign example
          </button>
          <button
            type="button"
            onClick={() =>
              loadExample("phishing")
            }
            className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs font-medium text-zinc-400 transition hover:border-white/20 hover:bg-white/[0.06] hover:text-zinc-200"
          >
            Load phishing example
          </button>
        </div>
        <form
          onSubmit={handleSubmit}
          className="space-y-5"
        >
          <div>
            <label
              htmlFor="email-subject"
              className="mb-2 block text-xs font-medium uppercase tracking-[0.12em] text-zinc-500"
            >
              Subject
            </label>
            <input
              id="email-subject"
              value={subject}
              onChange={(event) =>
                updateSubject(event.target.value)
              }
              placeholder="Email subject"
              className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-zinc-100 outline-none transition placeholder:text-zinc-700 focus:border-teal-400/40 focus:ring-2 focus:ring-teal-400/10"
            />
          </div>
          <div>
            <label
              htmlFor="email-body"
              className="mb-2 block text-xs font-medium uppercase tracking-[0.12em] text-zinc-500"
            >
              Message
            </label>
            <textarea
              id="email-body"
              value={body}
              onChange={(event) =>
                updateBody(event.target.value)
              }
              placeholder="Paste the email body here..."
              rows={11}
              className="w-full resize-none rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm leading-6 text-zinc-100 outline-none transition placeholder:text-zinc-700 focus:border-teal-400/40 focus:ring-2 focus:ring-teal-400/10"
            />
          </div>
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
                className="flex items-start gap-2 rounded-xl border border-red-400/20 bg-red-400/[0.06] px-4 py-3 text-sm text-red-300"
              >
                <AlertTriangle
                  size={17}
                  className="mt-0.5 shrink-0"
                />
                {error}
              </motion.div>
            )}
          </AnimatePresence>
          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 px-5 py-3 text-sm font-semibold text-[#07100f] transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-60"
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
                <Sparkles size={17} />
                Analyze email
              </>
            )}
          </button>
        </form>
      </section>
      {/* RESULT PANEL */}
      <section className="min-h-[540px] rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        <AnimatePresence mode="wait">
          {!result && !loading && (
            <motion.div
              key="empty"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="flex h-full min-h-[480px] flex-col items-center justify-center text-center"
            >
              <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-white/10 bg-white/[0.03]">
                <Mail
                  size={20}
                  className="text-zinc-500"
                />
              </div>
              <h3 className="mt-4 font-medium text-zinc-300">
                Awaiting analysis
              </h3>
              <p className="mt-2 max-w-xs text-sm leading-6 text-zinc-600">
                Submit an email to see the threat
                probability and its strongest local
                contributing features.
              </p>
            </motion.div>
          )}
          {loading && (
            <motion.div
              key="loading"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="space-y-5"
            >
              <div className="h-6 w-32 animate-pulse rounded bg-white/[0.06]" />
              <div className="h-24 animate-pulse rounded-2xl bg-white/[0.04]" />
              <div className="space-y-3">
                {Array.from({
                  length: 6,
                }).map((_, index) => (
                  <div
                    key={index}
                    className="h-12 animate-pulse rounded-xl bg-white/[0.035]"
                  />
                ))}
              </div>
            </motion.div>
          )}
          {result && !loading && (
            <motion.div
              key="result"
              initial={{
                opacity: 0,
                y: 8,
              }}
              animate={{
                opacity: 1,
                y: 0,
              }}
              exit={{
                opacity: 0,
              }}
              transition={{
                duration: 0.22,
              }}
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs font-medium uppercase tracking-[0.14em] text-zinc-600">
                    Assessment
                  </p>
                  <div className="mt-2 flex items-center gap-2">
                    {result.malicious ? (
                      <ShieldAlert
                        size={22}
                        className="text-red-400"
                      />
                    ) : (
                      <CheckCircle2
                        size={22}
                        className="text-emerald-400"
                      />
                    )}
                    <h2
                      className={`text-2xl font-semibold capitalize ${
                        result.malicious
                          ? "text-red-300"
                          : "text-emerald-300"
                      }`}
                    >
                      {result.prediction}
                    </h2>
                  </div>
                </div>
                <div
                  className={`rounded-full border px-3 py-1 text-xs font-medium ${
                    result.malicious
                      ? "border-red-400/20 bg-red-400/[0.06] text-red-300"
                      : "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300"
                  }`}
                >
                  {result.malicious
                    ? "Threat detected"
                    : "Low threat"}
                </div>
              </div>
              <div className="mt-7">
                <div className="flex items-end justify-between">
                  <div>
                    <p className="text-xs text-zinc-600">
                      Phishing probability
                    </p>
                    <p className="mt-1 text-4xl font-semibold tracking-tight text-zinc-100">
                      {formatPercent(
                        result.phishing_probability,
                      )}
                    </p>
                  </div>
                  <div className="text-right text-xs text-zinc-600">
                    Threshold
                    <div className="mt-1 font-medium text-zinc-400">
                      {formatPercent(
                        result.threshold,
                      )}
                    </div>
                  </div>
                </div>
                <div className="mt-4 h-2 overflow-hidden rounded-full bg-white/[0.06]">
                  <motion.div
                    initial={{
                      width: 0,
                    }}
                    animate={{
                      width: `${Math.min(
                        result.phishing_probability *
                          100,
                        100,
                      )}%`,
                    }}
                    transition={{
                      duration: 0.55,
                      ease: "easeOut",
                    }}
                    className={`h-full rounded-full ${
                      result.malicious
                        ? "bg-red-400"
                        : "bg-emerald-400"
                    }`}
                  />
                </div>
              </div>
              <div className="mt-8">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-medium text-zinc-300">
                    Strongest contributing signals
                  </h3>
                  <span className="text-xs text-zinc-600">
                    Top 10
                  </span>
                </div>
                <div className="space-y-2">
                  {result.explanation.top_features.map(
                    (
                      feature,
                      index,
                    ) => {
                      const phishingDirection =
                        feature.contribution >
                        0;
                      return (
                        <motion.div
                          key={`${feature.source}-${feature.feature}-${index}`}
                          initial={{
                            opacity: 0,
                            x: -4,
                          }}
                          animate={{
                            opacity: 1,
                            x: 0,
                          }}
                          transition={{
                            delay:
                              index * 0.025,
                          }}
                          className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.06] bg-black/10 px-3 py-2.5"
                        >
                          <div className="min-w-0">
                            <div className="truncate text-sm text-zinc-300">
                              {feature.feature}
                            </div>
                            <div className="mt-0.5 text-[11px] text-zinc-600">
                              {sourceLabel(
                                feature.source,
                              )}
                            </div>
                          </div>
                          <div
                            className={`shrink-0 font-mono text-xs ${
                              phishingDirection
                                ? "text-red-300"
                                : "text-emerald-300"
                            }`}
                          >
                            {feature.contribution >
                            0
                              ? "+"
                              : ""}
                            {feature.contribution.toFixed(
                              3,
                            )}
                          </div>
                        </motion.div>
                      );
                    },
                  )}
                </div>
              </div>
              <div className="mt-6 border-t border-white/[0.06] pt-4">
                <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs text-zinc-600">
                  <span>
                    Model{" "}
                    <strong className="font-medium text-zinc-400">
                      {result.model}
                    </strong>
                  </span>
                  <span>
                    Features{" "}
                    <strong className="font-medium text-zinc-400">
                      Word + character TF-IDF
                    </strong>
                  </span>
                </div>
                <p className="mt-4 text-xs leading-5 text-zinc-600">
                  {result.warning}
                </p>
              </div>
            {analysisPayload && (
              <AIInterpretationPanel
                key={`email-${completedAnalysisId}`}
                source="email"
                payload={analysisPayload}
              />
            )}
            </motion.div>
          )}
        </AnimatePresence>
      </section>
    </div>
  );
}
