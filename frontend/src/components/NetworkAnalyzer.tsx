import {
  useEffect,
  useRef,
  useState,
} from "react";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileSpreadsheet,
  LoaderCircle,
  Network,
  ShieldAlert,
  Upload,
} from "lucide-react";

import {
  AnimatePresence,
  motion,
} from "motion/react";

import {
  analyzeNetwork,
  analyzeNetworkCSV,
  getNetworkDemoSamples,
} from "../api/client";

import type {
  NetworkAnalysisResponse,
  NetworkBatchResponse,
  NetworkDemoSamplesResponse,
} from "../types/api";

import AIInterpretationPanel from "./AIInterpretationPanel";

function percent(
  value: number,
): string {
  return `${(value * 100).toFixed(3)}%`;
}
export default function NetworkAnalyzer() {
  const [samples, setSamples] =
    useState<NetworkDemoSamplesResponse | null>(
      null,
    );
  const [result, setResult] =
    useState<NetworkAnalysisResponse | null>(
      null,
    );
  const [batchResult, setBatchResult] =
    useState<NetworkBatchResponse | null>(
      null,
    );
  const [loading, setLoading] =
    useState(false);
  const [sampleLoading, setSampleLoading] =
    useState(true);
  const [error, setError] =
    useState<string | null>(null);
  const [selectedSample, setSelectedSample] =
    useState<"benign" | "attack" | null>(
      null,
    );
  const [selectedFile, setSelectedFile] =
    useState<File | null>(
      null,
    );
  const fileInputRef =
    useRef<HTMLInputElement | null>(
      null,
    );
  useEffect(() => {
    async function loadSamples() {
      try {
        const response =
          await getNetworkDemoSamples();
        setSamples(response);
      } catch (caughtError) {
        setError(
          caughtError instanceof Error
            ? caughtError.message
            : "Could not load Network demo samples.",
        );
      } finally {
        setSampleLoading(false);
      }
    }
    void loadSamples();
  }, []);
  async function runSample(
    type: "benign" | "attack",
  ) {
    if (!samples) {
      return;
    }
    const sample =
      type === "benign"
        ? samples.known_benign
        : samples.known_attack;
    setLoading(true);
    setError(null);
    setBatchResult(null);
    setSelectedSample(type);
    try {
      const response =
        await analyzeNetwork({
          features: sample.features,
        });
      setResult(response);
    } catch (caughtError) {
      setResult(null);
      setError(
        caughtError instanceof Error
          ? caughtError.message
          : "Network analysis failed.",
      );
    } finally {
      setLoading(false);
    }
  }
  async function uploadCSV() {
    if (!selectedFile) {
      setError(
        "Choose a CSV file before running batch analysis.",
      );
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    setSelectedSample(null);
    try {
      const response =
        await analyzeNetworkCSV(
          selectedFile,
        );
      setBatchResult(response);
    } catch (caughtError) {
      setBatchResult(null);
      setError(
        caughtError instanceof Error
          ? caughtError.message
          : "Network CSV analysis failed.",
      );
    } finally {
      setLoading(false);
    }
  }
  function handleFile(
    file: File | undefined,
  ) {
    if (!file) {
      return;
    }
    if (
      !file.name
        .toLowerCase()
        .endsWith(".csv")
    ) {
      setError(
        "Please choose a CSV file.",
      );
      return;
    }
    setSelectedFile(file);
    setError(null);
    setResult(null);
    setBatchResult(null);
    setSelectedSample(null);
  }
  return (
    <div className="grid gap-6 lg:grid-cols-[1.05fr_0.95fr]">
      {/* CONTROL PANEL */}
      <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        <div className="flex items-center gap-2 text-sm font-medium text-teal-300">
          <Network size={16} />
          Network inspection
        </div>
        <h2 className="mt-2 text-xl font-semibold text-zinc-100">
          Analyze network flow features
        </h2>
        <p className="mt-1 max-w-xl text-sm leading-6 text-zinc-500">
          Uses the frozen 77-feature CICIDS-style
          LightGBM detector with native additive local
          explanations.
        </p>
        {/* DEMO SAMPLES */}
        <div className="mt-7">
          <p className="text-xs font-medium uppercase tracking-[0.12em] text-zinc-500">
            Benchmark samples
          </p>
          <p className="mt-2 text-sm leading-6 text-zinc-600">
            These examples come directly from the
            frozen benchmark test split.
          </p>
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <button
              type="button"
              disabled={
                sampleLoading ||
                loading ||
                !samples
              }
              onClick={() =>
                void runSample("benign")
              }
              className={`rounded-xl border p-4 text-left transition ${
                selectedSample === "benign"
                  ? "border-emerald-400/30 bg-emerald-400/[0.06]"
                  : "border-white/[0.08] bg-black/10 hover:border-white/15 hover:bg-white/[0.03]"
              }`}
            >
              <div className="flex items-center gap-2">
                <CheckCircle2
                  size={17}
                  className="text-emerald-400"
                />
                <span className="text-sm font-medium text-zinc-200">
                  Known benign
                </span>
              </div>
              <p className="mt-2 text-xs leading-5 text-zinc-600">
                Genuine BENIGN flow from the
                benchmark test split.
              </p>
            </button>
            <button
              type="button"
              disabled={
                sampleLoading ||
                loading ||
                !samples
              }
              onClick={() =>
                void runSample("attack")
              }
              className={`rounded-xl border p-4 text-left transition ${
                selectedSample === "attack"
                  ? "border-red-400/30 bg-red-400/[0.06]"
                  : "border-white/[0.08] bg-black/10 hover:border-white/15 hover:bg-white/[0.03]"
              }`}
            >
              <div className="flex items-center gap-2">
                <ShieldAlert
                  size={17}
                  className="text-red-400"
                />
                <span className="text-sm font-medium text-zinc-200">
                  Known attack
                </span>
              </div>
              <p className="mt-2 text-xs leading-5 text-zinc-600">
                Genuine attack flow from the
                benchmark test split.
              </p>
            </button>
          </div>
        </div>
        {/* CSV */}
        <div className="mt-8 border-t border-white/[0.06] pt-7">
          <div className="flex items-center gap-2">
            <FileSpreadsheet
              size={16}
              className="text-teal-300"
            />
            <p className="text-sm font-medium text-zinc-300">
              Batch CSV analysis
            </p>
          </div>
          <p className="mt-2 text-sm leading-6 text-zinc-600">
            Upload a CSV containing all 77 frozen
            network feature columns. Additional metadata
            columns are ignored.
          </p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(event) =>
              handleFile(
                event.target.files?.[0],
              )
            }
          />
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              fileInputRef.current?.click()
            }
            onKeyDown={(event) => {
              if (
                event.key === "Enter" ||
                event.key === " "
              ) {
                fileInputRef.current?.click();
              }
            }}
            onDragOver={(event) =>
              event.preventDefault()
            }
            onDrop={(event) => {
              event.preventDefault();
              handleFile(
                event.dataTransfer
                  .files[0],
              );
            }}
            className="mt-4 flex min-h-36 cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-white/10 bg-black/10 px-5 text-center transition hover:border-teal-400/25 hover:bg-teal-400/[0.02]"
          >
            <Upload
              size={21}
              className="text-zinc-500"
            />
            {selectedFile ? (
              <>
                <p className="mt-3 max-w-full truncate text-sm font-medium text-zinc-300">
                  {selectedFile.name}
                </p>
                <p className="mt-1 text-xs text-zinc-600">
                  {(
                    selectedFile.size /
                    1024
                  ).toFixed(1)}{" "}
                  KB
                </p>
              </>
            ) : (
              <>
                <p className="mt-3 text-sm text-zinc-400">
                  Drop a CSV here or click to browse
                </p>
                <p className="mt-1 text-xs text-zinc-700">
                  Maximum 10 MB / 5,000 rows
                </p>
              </>
            )}
          </div>
          <button
            type="button"
            onClick={() =>
              void uploadCSV()
            }
            disabled={
              loading ||
              !selectedFile
            }
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 px-5 py-3 text-sm font-semibold text-[#07100f] transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading &&
            selectedFile ? (
              <>
                <LoaderCircle
                  size={17}
                  className="animate-spin"
                />
                Analyzing CSV
              </>
            ) : (
              <>
                <Activity size={17} />
                Analyze CSV
              </>
            )}
          </button>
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
              className="mt-5 flex items-start gap-2 rounded-xl border border-red-400/20 bg-red-400/[0.06] px-4 py-3 text-sm text-red-300"
            >
              <AlertTriangle
                size={17}
                className="mt-0.5 shrink-0"
              />
              {error}
            </motion.div>
          )}
        </AnimatePresence>
      </section>
      {/* RESULTS */}
      <section className="min-h-[590px] rounded-2xl border border-white/10 bg-white/[0.025] p-5 sm:p-6">
        {!result &&
        !batchResult &&
        !loading && (
          <div className="flex h-full min-h-[520px] flex-col items-center justify-center text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-white/10 bg-white/[0.03]">
              <Activity
                size={21}
                className="text-zinc-500"
              />
            </div>
            <h3 className="mt-4 font-medium text-zinc-300">
              Awaiting network data
            </h3>
            <p className="mt-2 max-w-xs text-sm leading-6 text-zinc-600">
              Analyze a genuine benchmark sample
              or upload a compatible CICIDS-style
              feature CSV.
            </p>
          </div>
        )}
        {loading && (
          <div className="space-y-4">
            <div className="h-8 w-40 animate-pulse rounded bg-white/[0.05]" />
            <div className="h-28 animate-pulse rounded-2xl bg-white/[0.04]" />
            {Array.from({
              length: 6,
            }).map((_, index) => (
              <div
                key={index}
                className="h-12 animate-pulse rounded-xl bg-white/[0.035]"
              />
            ))}
          </div>
        )}
        {/* SINGLE FLOW RESULT */}
        {result &&
        !loading && (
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
            <p className="text-xs uppercase tracking-[0.14em] text-zinc-600">
              Network assessment
            </p>
            <div className="mt-2 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2">
                {result.malicious ? (
                  <ShieldAlert
                    size={23}
                    className="text-red-400"
                  />
                ) : (
                  <CheckCircle2
                    size={23}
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
              <span
                className={`rounded-full border px-3 py-1 text-xs ${
                  result.malicious
                    ? "border-red-400/20 bg-red-400/[0.06] text-red-300"
                    : "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300"
                }`}
              >
                {result.feature_count} features
              </span>
            </div>
            <div className="mt-7">
              <div className="flex items-end justify-between">
                <div>
                  <p className="text-xs text-zinc-600">
                    Attack probability
                  </p>
                  <p className="mt-1 text-4xl font-semibold tracking-tight text-zinc-100">
                    {percent(
                      result.attack_probability,
                    )}
                  </p>
                </div>
                <div className="text-right text-xs text-zinc-600">
                  Threshold
                  <div className="mt-1 text-zinc-400">
                    {percent(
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
                      result.attack_probability *
                        100,
                      100,
                    )}%`,
                  }}
                  transition={{
                    duration: 0.55,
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
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-medium text-zinc-300">
                  Strongest local contributions
                </h3>
                <span className="text-xs text-zinc-600">
                  Top 10
                </span>
              </div>
              <div className="mt-3 space-y-2">
                {result.explanation
                  .top_features
                  .map(
                    (
                      feature,
                      index,
                    ) => (
                      <motion.div
                        key={`${feature.feature}-${index}`}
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
                            index *
                            0.025,
                        }}
                        className="flex items-center justify-between gap-4 rounded-xl border border-white/[0.06] bg-black/10 px-3 py-2.5"
                      >
                        <div className="min-w-0">
                          <p className="truncate text-sm text-zinc-300">
                            {
                              feature.feature
                            }
                          </p>
                          <p className="mt-0.5 truncate font-mono text-[10px] text-zinc-700">
                            value{" "}
                            {feature.value.toPrecision(
                              4,
                            )}
                          </p>
                        </div>
                        <div
                          className={`shrink-0 font-mono text-xs ${
                            feature.direction ===
                            "attack"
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
                    ),
                  )}
              </div>
            </div>
            <div className="mt-6 border-t border-white/[0.06] pt-4">
              <p className="text-xs text-zinc-600">
                Model{" "}
                <span className="font-medium text-zinc-400">
                  {result.model}
                </span>
              </p>
              <p className="mt-4 text-xs leading-5 text-zinc-600">
                {result.warning}
              </p>
            </div>
            {/* Opt-in explanation for the exact analyzed single-flow fixture.
                CSV mode has no per-row XAI and is excluded. */}
            {selectedSample && samples && (
              <AIInterpretationPanel
                key={`network-${selectedSample}`}
                source="network"
                payload={{
                  features:
                    selectedSample === "benign"
                      ? samples.known_benign.features
                      : samples.known_attack.features,
                }}
              />
            )}
          </motion.div>
        )}
        {/* CSV RESULT */}
        {batchResult &&
        !loading && (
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
            <p className="text-xs uppercase tracking-[0.14em] text-zinc-600">
              Batch assessment
            </p>
            <h2 className="mt-2 text-2xl font-semibold text-zinc-100">
              {batchResult.rows_received} flows analyzed
            </h2>
            <div className="mt-6 grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-white/[0.07] bg-black/10 p-4">
                <p className="text-xs text-zinc-600">
                  Benign
                </p>
                <p className="mt-1 text-2xl font-semibold text-emerald-300">
                  {batchResult.benign_count}
                </p>
              </div>
              <div className="rounded-xl border border-white/[0.07] bg-black/10 p-4">
                <p className="text-xs text-zinc-600">
                  Attack
                </p>
                <p className="mt-1 text-2xl font-semibold text-red-300">
                  {batchResult.attack_count}
                </p>
              </div>
              <div className="rounded-xl border border-white/[0.07] bg-black/10 p-4">
                <p className="text-xs text-zinc-600">
                  Attack rate
                </p>
                <p className="mt-1 text-2xl font-semibold text-zinc-200">
                  {percent(
                    batchResult.attack_rate,
                  )}
                </p>
              </div>
            </div>
            <div className="mt-7">
              <h3 className="text-sm font-medium text-zinc-300">
                Flow results
              </h3>
              <div className="mt-3 max-h-[320px] overflow-y-auto rounded-xl border border-white/[0.06]">
                {batchResult.results.map(
                  (row) => (
                    <div
                      key={
                        row.row_number
                      }
                      className="flex items-center justify-between border-b border-white/[0.05] px-4 py-3 last:border-b-0"
                    >
                      <div>
                        <p className="text-sm text-zinc-300">
                          Flow{" "}
                          {row.row_number}
                        </p>
                        <p
                          className={`mt-0.5 text-xs ${
                            row.malicious
                              ? "text-red-300"
                              : "text-emerald-300"
                          }`}
                        >
                          {
                            row.prediction
                          }
                        </p>
                      </div>
                      <p className="font-mono text-xs text-zinc-400">
                        {percent(
                          row.attack_probability,
                        )}
                      </p>
                    </div>
                  ),
                )}
              </div>
            </div>
            {batchResult
              .ignored_columns
              .length > 0 && (
              <p className="mt-4 text-xs leading-5 text-zinc-600">
                Ignored metadata columns:{" "}
                {batchResult
                  .ignored_columns
                  .join(", ")}
              </p>
            )}
          </motion.div>
        )}
      </section>
    </div>
  );
}