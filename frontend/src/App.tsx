import { useState } from "react";

import {
  Link2,
  Mail,
  Network,
  ShieldCheck,
} from "lucide-react";

import {
  AnimatePresence,
  motion,
} from "motion/react";

import EmailAnalyzer from "./components/EmailAnalyzer";
import URLAnalyzer from "./components/URLAnalyzer";
import NetworkAnalyzer from "./components/NetworkAnalyzer";

type DetectorTab =
  | "email"
  | "url"
  | "network";


const tabs: {
  id: DetectorTab;
  label: string;
  icon: typeof Mail;
}[] = [
  {
    id: "email",
    label: "Email",
    icon: Mail,
  },
  {
    id: "url",
    label: "URL",
    icon: Link2,
  },
  {
    id: "network",
    label: "Network",
    icon: Network,
  },
];




function App() {
  const [activeTab, setActiveTab] =
    useState<DetectorTab>("email");


  return (
    <div className="min-h-screen bg-[#090b0f] text-zinc-100">

      {/* HEADER */}
      <header className="border-b border-white/[0.06]">

        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-5 sm:px-6 lg:px-8">

          <div className="flex items-center gap-3">

            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-teal-400/20 bg-teal-400/[0.08]">
              <ShieldCheck
                size={19}
                className="text-teal-300"
              />
            </div>

            <div>
              <h1 className="text-sm font-semibold tracking-wide text-zinc-100">
                Explainable Threat Detection
              </h1>

              <p className="text-[11px] text-zinc-600">
                Research inference console
              </p>
            </div>

          </div>


          <div className="flex items-center gap-2 rounded-full border border-emerald-400/15 bg-emerald-400/[0.05] px-3 py-1.5 text-xs text-emerald-300">

            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />

            System online

          </div>

        </div>

      </header>


      {/* MAIN */}
      <main className="mx-auto max-w-7xl px-5 py-8 sm:px-6 lg:px-8">

        <section className="mb-8">

          <p className="text-xs font-medium uppercase tracking-[0.16em] text-teal-400/80">
            Explainable AI security
          </p>

          <h2 className="mt-3 max-w-3xl text-3xl font-semibold tracking-[-0.025em] text-zinc-100 sm:text-4xl">
            Inspect suspicious content with
            interpretable machine learning.
          </h2>

          <p className="mt-4 max-w-2xl text-sm leading-6 text-zinc-500">
            Analyze email content, URLs and
            CICIDS-style network flows using
            frozen research models and local
            feature-level explanations.
          </p>

        </section>


        {/* TABS */}
        <nav className="mb-6 flex w-fit rounded-xl border border-white/[0.07] bg-white/[0.02] p-1">

          {tabs.map(
            ({
              id,
              label,
              icon: Icon,
            }) => {

              const active =
                activeTab === id;

              return (
                <button
                  key={id}
                  onClick={() =>
                    setActiveTab(id)
                  }
                  className={`relative flex items-center gap-2 rounded-lg px-4 py-2 text-sm transition ${
                    active
                      ? "text-zinc-100"
                      : "text-zinc-600 hover:text-zinc-300"
                  }`}
                >

                  {active && (
                    <motion.div
                      layoutId="active-tab"
                      className="absolute inset-0 rounded-lg border border-white/[0.08] bg-white/[0.06]"
                      transition={{
                        type: "spring",
                        bounce: 0.18,
                        duration: 0.45,
                      }}
                    />
                  )}

                  <Icon
                    size={15}
                    className="relative"
                  />

                  <span className="relative">
                    {label}
                  </span>

                </button>
              );
            },
          )}

        </nav>


        {/* CONTENT */}
        <AnimatePresence mode="wait">

          <motion.div
            key={activeTab}
            initial={{
              opacity: 0,
              y: 4,
            }}
            animate={{
              opacity: 1,
              y: 0,
            }}
            exit={{
              opacity: 0,
              y: -4,
            }}
            transition={{
              duration: 0.18,
            }}
          >

            {activeTab ===
              "email" && (
              <EmailAnalyzer />
            )}

            {activeTab ===
              "url" && (
              <URLAnalyzer />
            )}

            {activeTab ===
              "network" && (
              <NetworkAnalyzer />
            )}

          </motion.div>

        </AnimatePresence>

      </main>


      <footer className="mx-auto max-w-7xl px-5 pb-8 pt-6 text-xs text-zinc-700 sm:px-6 lg:px-8">
        Predictions are decision-support
        outputs from experimental research
        models and should not be interpreted
        as definitive security guarantees.
      </footer>

    </div>
  );
}


export default App;