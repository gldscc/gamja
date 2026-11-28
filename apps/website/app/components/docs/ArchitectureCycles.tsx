"use client";

import { useState, type ReactNode } from "react";

interface CycleStepInfo {
  title: string;
  summary: string;
  headline: string;
}

function CycleFrame({
  title,
  steps,
  step,
  onStepChange,
  diagramLabel,
  children,
}: {
  title: string;
  steps: [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo];
  step: number;
  onStepChange: (next: number) => void;
  diagramLabel: string;
  children: ReactNode;
}) {
  const current = steps[step];

  return (
    <div className="my-6 overflow-hidden rounded-2xl border border-fd-border bg-[#121316] text-white not-prose">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-5 py-3.5">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-white">{title}</div>
          <div className="mt-0.5 font-mono text-xs text-[#64d2ff]">{current.headline}</div>
        </div>
        <div className="inline-flex items-center gap-2">
          <button
            type="button"
            disabled={step === 0}
            onClick={() => onStepChange(Math.max(0, step - 1))}
            className="rounded-full bg-white/10 px-3 py-1.5 text-xs font-medium text-white transition-colors duration-200 hover:bg-white/20 disabled:cursor-default disabled:opacity-35"
          >
            ‹ Prev
          </button>
          <span className="min-w-[44px] text-center font-mono text-xs text-[#9a9aa2]">
            {step + 1} / 4
          </span>
          <button
            type="button"
            disabled={step === 3}
            onClick={() => onStepChange(Math.min(3, step + 1))}
            className="rounded-full bg-white/10 px-3 py-1.5 text-xs font-medium text-white transition-colors duration-200 hover:bg-white/20 disabled:cursor-default disabled:opacity-35"
          >
            Next ›
          </button>
        </div>
      </div>

      <div className="bg-[#0a0b0d] p-5">
        <svg viewBox="0 0 880 198" className="block w-full h-auto" role="img" aria-label={diagramLabel}>
          {children}
        </svg>
      </div>

      <div className="grid grid-cols-1 border-t border-white/10 sm:grid-cols-2 lg:grid-cols-4">
        {steps.map((item, idx) => {
          const isCurrent = idx === step;
          return (
            <button
              key={item.title}
              type="button"
              aria-current={isCurrent ? "step" : undefined}
              onClick={() => onStepChange(idx)}
              className={`border-b border-white/10 px-4 py-3 text-left transition-colors duration-200 sm:border-r lg:border-b-0 last:border-r-0 ${
                isCurrent
                  ? "bg-[#2997ff]/15 text-white"
                  : "bg-transparent text-[#86868b] hover:bg-white/5 hover:text-white"
              }`}
            >
              <span className="block text-xs font-semibold text-inherit">{item.title}</span>
              <span
                className={`mt-1 block text-xs leading-snug ${
                  isCurrent ? "text-[#cce6ff]" : "text-[#9a9aa2]"
                }`}
              >
                {item.summary}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

const CYCLE_1_STEPS: [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo] = [
  {
    title: "1. Authenticate",
    summary: "Zone 1 gateway checks SigV4 & RBAC",
    headline: "Step 1/4 · Zone 1 gateway verifies SigV4 & routes P1 write",
  },
  {
    title: "2. Quorum Flush",
    summary: "3-node WAL approval sync (RPO=0)",
    headline: "Step 2/4 · 3 storage nodes flush payload + approval proof (RPO=0)",
  },
  {
    title: "3. Client 200 OK",
    summary: "Immediate read visibility unlocked",
    headline: "Step 3/4 · Client receives 200 OK; read view switches lock-free",
  },
  {
    title: "4. Seal & Telemetry",
    summary: "Zstd + LRC 1.33x parity + Shield check",
    headline: "Step 4/4 · P2 background seals LRC(12,2,2) & updates Shield counters",
  },
];

export function WriteReplicationCycle() {
  const [step, setStep] = useState(0);
  const pktPositions = [286, 516, 86, 768];
  const pktTexts = ["PUT 4 MB", "WAL SYNC", "200 OK", "LRC 1.33x"];
  const pktColors = ["#0071e3", "#0071e3", "#248a3d", "#0071e3"];

  return (
    <CycleFrame
      title="Cycle 1 · Write Durability, Replication & Cold Tiering Telemetry"
      steps={CYCLE_1_STEPS}
      step={step}
      onStepChange={setStep}
      diagramLabel="Write durability cycle from Zone 1 gateway through 3-node quorum flush to cold LRC erasure tiering"
    >
      <rect
        x="14"
        y="40"
        width="144"
        height="88"
        rx="12"
        fill="#17191e"
        stroke={step === 0 || step === 2 ? (step === 2 ? "#30d158" : "#2997ff") : "rgba(255,255,255,0.16)"}
        strokeWidth={step === 0 || step === 2 ? 1.8 : 1.2}
      />
      <text x="86" y="76" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Client App
      </text>
      <text x="86" y="98" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        PUT dataset.bin
      </text>

      <line x1="158" y1="84" x2="210" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" />

      <rect
        x="210"
        y="40"
        width="152"
        height="88"
        rx="12"
        fill="#17191e"
        stroke={step === 0 ? "#2997ff" : "rgba(255,255,255,0.16)"}
        strokeWidth={step === 0 ? 1.8 : 1.2}
      />
      <text x="286" y="76" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Zone 1 Gateway
      </text>
      <text x="286" y="98" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        SigV4 + P1 Route
      </text>

      <line x1="362" y1="84" x2="414" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" />

      <rect
        x="414"
        y="22"
        width="204"
        height="124"
        rx="12"
        fill="#17191e"
        stroke={step === 1 ? "#2997ff" : step === 2 ? "#30d158" : "rgba(255,255,255,0.16)"}
        strokeWidth={step === 1 || step === 2 ? 1.8 : 1.2}
      />
      <text x="516" y="48" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        3-Node Quorum WAL
      </text>
      <rect x="430" y="64" width="52" height="32" rx="6" fill={step >= 1 ? "#0e3521" : "#23262e"} />
      <text x="456" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Node 1</text>
      <rect x="490" y="64" width="52" height="32" rx="6" fill={step >= 1 ? "#0e3521" : "#23262e"} />
      <text x="516" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Node 2</text>
      <rect x="550" y="64" width="52" height="32" rx="6" fill={step >= 1 ? "#0e3521" : "#23262e"} />
      <text x="576" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Node 3</text>
      <text x="516" y="124" fill={step >= 1 ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        {step >= 1 ? "WAL synced on 3/3 nodes" : "RPO=0 flush before ACK"}
      </text>

      <line x1="618" y1="84" x2="670" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" strokeDasharray="4 4" />

      <rect
        x="670"
        y="34"
        width="196"
        height="100"
        rx="12"
        fill="#17191e"
        stroke={step === 3 ? "#2997ff" : "rgba(255,255,255,0.16)"}
        strokeWidth={step === 3 ? 1.8 : 1.2}
      />
      <text x="768" y="64" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Cold LRC(12,2,2)
      </text>
      <text x="768" y="86" fill={step === 3 ? "#64d2ff" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        {step === 3 ? "Sealed 1.33x (-55% disk)" : "3.0x -> 1.33x parity"}
      </text>
      <text x="768" y="108" fill={step === 3 ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {step === 3 ? "Zstd telemetry: 2.8x OK" : "Shield counter ready"}
      </text>

      <g transform={`translate(${pktPositions[step]}, 170)`}>
        <rect x="-58" y="-13" width="116" height="26" rx="13" fill={pktColors[step]} />
        <text x="0" y="4" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="11" fontWeight="600" textAnchor="middle">
          {pktTexts[step]}
        </text>
      </g>
    </CycleFrame>
  );
}

const CYCLE_2_STEPS: [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo] = [
  {
    title: "1. Live Base",
    summary: "main points to immutable A, B, C",
    headline: "Step 1/4 · main points to immutable shared chunks A, B, C",
  },
  {
    title: "2. Fork & Pin",
    summary: "exp-rag clones pointer in < 1 ms",
    headline: "Step 2/4 · Fork exp-rag root pointer (< 1 ms · 0 B) & pin GC generation",
  },
  {
    title: "3. Write Delta",
    summary: "Only modified Chunk C' is written",
    headline: "Step 3/4 · Branch mutation appends Chunk C' into isolated delta overlay",
  },
  {
    title: "4. Time-Travel",
    summary: "main sees C · exp-rag sees C'",
    headline: "Step 4/4 · Isolated branch reads + AsOfMs time-travel with zero restore wait",
  },
];

export function BranchTimeTravelCycle() {
  const [step, setStep] = useState(0);

  return (
    <CycleFrame
      title="Cycle 2 · Zero-Copy Branch Fork, Time-Travel & GC Pinning"
      steps={CYCLE_2_STEPS}
      step={step}
      onStepChange={setStep}
      diagramLabel="Zero-copy branch creating a new root pointer, pinning GC generation, and writing only one delta block"
    >
      <rect x="108" y="16" width="196" height="42" rx="8" fill="#1f232b" stroke="#ffffff" strokeWidth="1.5" />
      <text x="206" y="41" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" fontWeight="600" textAnchor="middle">
        main root (10 TB)
      </text>

      <g opacity={step >= 1 ? 1 : 0.16}>
        <rect x="514" y="16" width="256" height="42" rx="8" fill="#0d2542" stroke="#2997ff" strokeWidth="1.8" />
        <text x="642" y="34" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="11.5" fontWeight="600" textAnchor="middle">
          exp-rag root (&lt; 1 ms · 0 B)
        </text>
        <text x="642" y="50" fill="#cce6ff" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
          GC base_generation pinned
        </text>
      </g>

      <rect x="58" y="128" width="160" height="54" rx="8" fill="#17191e" stroke="rgba(255,255,255,0.28)" />
      <text x="138" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">Chunk A</text>
      <text x="138" y="169" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">shared · 0 B copied</text>

      <rect x="246" y="128" width="160" height="54" rx="8" fill="#17191e" stroke="rgba(255,255,255,0.28)" />
      <text x="326" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">Chunk B</text>
      <text x="326" y="169" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">shared · 0 B copied</text>

      <rect
        x="434"
        y="128"
        width="160"
        height="54"
        rx="8"
        fill="#17191e"
        stroke={step === 3 ? "#30d158" : "rgba(255,255,255,0.28)"}
        strokeWidth={step === 3 ? 1.8 : 1.2}
      />
      <text x="514" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">Chunk C</text>
      <text x="514" y="169" fill={step === 3 ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {step === 3 ? "main + AsOfMs history" : "main original"}
      </text>

      <g opacity={step >= 2 ? 1 : 0.14}>
        <rect x="646" y="128" width="176" height="54" rx="8" fill="#0d2542" stroke="#2997ff" strokeWidth="1.8" />
        <text x="734" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" fontWeight="600" textAnchor="middle">
          Chunk C&apos; (Delta)
        </text>
        <text x="734" y="169" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
          exp-rag write only
        </text>
      </g>

      <g stroke="rgba(255,255,255,0.5)" strokeWidth="1.4">
        <line x1="175" y1="58" x2="138" y2="126" />
        <line x1="206" y1="58" x2="326" y2="126" />
        <line x1="240" y1="58" x2="500" y2="126" />
      </g>

      <g stroke="#2997ff" strokeWidth="1.4" strokeDasharray="4 4" opacity={step >= 1 ? 0.85 : 0.12}>
        <line x1="590" y1="58" x2="160" y2="126" />
        <line x1="620" y1="58" x2="346" y2="126" />
      </g>
      <line x1="650" y1="58" x2="532" y2="126" stroke="#2997ff" strokeWidth="1.4" strokeDasharray="4 4" opacity={step === 1 ? 0.85 : 0.08} />
      <line x1="684" y1="58" x2="734" y2="126" stroke="#64d2ff" strokeWidth="2.2" opacity={step >= 2 ? 1 : 0} />
    </CycleFrame>
  );
}

const CYCLE_3_STEPS: [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo] = [
  {
    title: "1. Incremental Ingest",
    summary: "0 ms S3 outbox + FastCDC diff",
    headline: "Step 1/4 · S3 PutObject emits non-blocking event; FastCDC skips unchanged chunks",
  },
  {
    title: "2. 1-Bit Screen",
    summary: "87.56% pruned locally per shard",
    headline: "Step 2/4 · Shards run 1-bit Hamming screening locally (87.56% pruned)",
  },
  {
    title: "3. 4-Bit + BM25",
    summary: "Top-K IDs cross wire (-61.85%)",
    headline: "Step 3/4 · 4-bit RaBitQ + BM25 RRF returns only Top-K IDs (-61.85% wire bytes)",
  },
  {
    title: "4. Exact Rerank",
    summary: "100% recall in 25.0 us p99",
    headline: "Step 4/4 · Error-bound early-stopping rerank + selective BatchGet (Recall@10 = 1.0)",
  },
];

export function AutoRagHybridCycle() {
  const [step, setStep] = useState(0);
  const barWidths = [242, 48, 24, 24];
  const barTexts = ["1,000 candidates", "124 kept (1-bit)", "Top-K IDs", "Top-K IDs"];

  return (
    <CycleFrame
      title="Cycle 3 · Auto-RAG Incremental Indexing & Hybrid Cascade Retrieval"
      steps={CYCLE_3_STEPS}
      step={step}
      onStepChange={setStep}
      diagramLabel="Auto-RAG incremental indexing and multi-shard hybrid vector cascade retrieval cycle"
    >
      <rect
        x="14"
        y="46"
        width="172"
        height="98"
        rx="12"
        fill="#17191e"
        stroke={step === 0 ? "#2997ff" : "rgba(255,255,255,0.2)"}
        strokeWidth={step === 0 ? 1.8 : 1.3}
      />
      <text x="100" y="78" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">
        {step === 0 ? "Auto-RAG Diff" : "Table Gateway"}
      </text>
      <text x="100" y="100" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {step === 0 ? "FastCDC + BLAKE3" : "BM25 + RaBitQ4"}
      </text>
      <text x="100" y="120" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {step === 0 ? "0 ms S3 Put stall" : "include_item=false"}
      </text>

      <g stroke="rgba(255,255,255,0.22)" strokeWidth="1.4">
        <line x1="186" y1="95" x2="256" y2="38" />
        <line x1="186" y1="95" x2="256" y2="95" />
        <line x1="186" y1="95" x2="256" y2="152" />
      </g>

      {[0, 1, 2].map((idx) => {
        const y = 14 + idx * 58;
        return (
          <g key={idx}>
            <rect
              x="256"
              y={y}
              width="356"
              height="46"
              rx="10"
              fill="#17191e"
              stroke={step === 1 || step === 2 ? "#2997ff" : "rgba(255,255,255,0.16)"}
              strokeWidth={step === 1 || step === 2 ? 1.6 : 1.2}
            />
            <text x="274" y={y + 28} fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="11.5" fontWeight="600">
              Shard {idx + 1}
            </text>
            <rect
              x="352"
              y={y + 11}
              width={barWidths[step]}
              height="24"
              rx="6"
              fill="#2997ff"
              opacity={step >= 1 ? 0.55 : 0.28}
            />
            <text x="364" y={y + 27} fill="#e5e5ea" fontFamily="ui-monospace, monospace" fontSize="11">
              {barTexts[step]}
            </text>
          </g>
        );
      })}

      <g stroke="#30d158" strokeWidth="1.6" opacity={step >= 2 ? 0.95 : 0.2}>
        <line x1="612" y1="38" x2="684" y2="95" />
        <line x1="612" y1="95" x2="684" y2="95" />
        <line x1="612" y1="152" x2="684" y2="95" />
      </g>

      <rect
        x="684"
        y="46"
        width="182"
        height="98"
        rx="12"
        fill="#17191e"
        stroke={step === 3 ? "#30d158" : "rgba(255,255,255,0.16)"}
        strokeWidth={step === 3 ? 1.8 : 1.2}
      />
      <text x="775" y="78" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Exact Top-K
      </text>
      <text x="775" y="100" fill={step === 3 ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        {step === 3 ? "25.0 us · 100% recall" : step === 2 ? "Selective BatchGet" : "Waiting for shards"}
      </text>
      <text x="775" y="120" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {step === 3 ? "7.08% reranks skipped" : "-61.85% wire payload"}
      </text>
    </CycleFrame>
  );
}

const CYCLE_4_STEPS: [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo] = [
  {
    title: "1. 0% Idle Watch",
    summary: "Zstd 2.8x · Decision AI at 0% CPU",
    headline: "Step 1/4 · Normal writes maintain Zstd 2.8x; Decision AI consumes 0% CPU",
  },
  {
    title: "2. Tier-1 Contain",
    summary: "1.01x burst -> WORM + 403 Quarantine",
    headline: "Step 2/4 · Pure-Rust Tier-1 seals WORM snapshot & quarantines suspect key",
  },
  {
    title: "3. Tier-2 Dossier",
    summary: "Scrubbed BLAKE3 evidence assembled",
    headline: "Step 3/4 · Tier2EvidenceDossier scrubbed & routed via Tier2ApprovalMode",
  },
  {
    title: "4. AI or Fallback",
    summary: "OpenRouter Auto-Approve / Human gate",
    headline: "Step 4/4 · OpenRouter Auto-Approve (>=85%, 12/hr cap) or air-gapped human approval",
  },
];

export function DecisionAiCycle() {
  const [step, setStep] = useState(0);
  const attacked = step >= 1;
  const tier1Active = step === 1;
  const dossierActive = step === 2;
  const reviewActive = step === 3;

  return (
    <CycleFrame
      title="Cycle 4 · Event-Driven Decision AI: Tier-1 Rust + Tier-2 Dossier & OpenRouter Auto-Approve"
      steps={CYCLE_4_STEPS}
      step={step}
      onStepChange={setStep}
      diagramLabel="Event-driven Decision AI cycle from normal idle to pure-Rust Tier-1 containment and Tier-2 evidence dossier adjudication"
    >
      <rect
        x="14"
        y="32"
        width="192"
        height="120"
        rx="12"
        fill="#17191e"
        stroke={attacked ? "#ff453a" : "#30d158"}
        strokeWidth="1.8"
      />
      <text x="110" y="64" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Write Telemetry
      </text>
      <text x="110" y="92" fill={attacked ? "#ff453a" : "#30d158"} fontFamily="ui-monospace, monospace" fontSize="14.5" fontWeight="600" textAnchor="middle">
        {attacked ? "Zstd 1.01x !" : "Zstd 2.8x OK"}
      </text>
      <text x="110" y="118" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {attacked ? "ransomware_suspected" : "key: app-prod-01"}
      </text>
      <text x="110" y="136" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {attacked ? "CloudEvent emitted" : "0% CPU polling"}
      </text>

      <line x1="206" y1="92" x2="246" y2="92" stroke="rgba(255,255,255,0.24)" strokeWidth="1.6" />

      <rect
        x="246"
        y="32"
        width="244"
        height="120"
        rx="12"
        fill="#17191e"
        stroke={tier1Active ? "#ff453a" : dossierActive ? "#2997ff" : "rgba(255,255,255,0.18)"}
        strokeDasharray={step === 0 ? "5 4" : undefined}
        strokeWidth={tier1Active || dossierActive ? 1.8 : 1.2}
      />
      <text x="368" y="60" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
        Decision AI (Pure Rust)
      </text>
      <text x="368" y="84" fill={step === 0 ? "#86868b" : "#64d2ff"} fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        {step === 0
          ? "IDLE · 0% CPU"
          : tier1Active
            ? "Tier-1: WORM Lock + 403"
            : "Tier2EvidenceDossier"}
      </text>
      <text x="368" y="108" fill={attacked ? "#e5e5ea" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {step <= 1
          ? "Offline deterministic rules"
          : "Scrubbed + BLAKE3 sealed"}
      </text>
      <text x="368" y="130" fill={dossierActive ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {dossierActive ? "Mode: auto_approve | advisory" : "Zero steady-state LLM calls"}
      </text>

      <line x1="490" y1="92" x2="530" y2="92" stroke="rgba(255,255,255,0.24)" strokeWidth="1.6" />

      <rect
        x="530"
        y="22"
        width="336"
        height="142"
        rx="12"
        fill="#17191e"
        stroke={reviewActive ? "#30d158" : tier1Active ? "#ff453a" : "rgba(255,255,255,0.18)"}
        strokeWidth={reviewActive || tier1Active ? 1.8 : 1.2}
      />
      <text x="550" y="50" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600">
        Tier-2 Adjudication &amp; Containment
      </text>
      <text x="550" y="78" fill={attacked ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11">
        {attacked ? "1. WORM Snapshot: LOCKED" : "1. WORM Snapshot: standby"}
      </text>
      <text x="550" y="102" fill={attacked ? "#ff6961" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11">
        {attacked ? "2. Principal Key: 403 QUARANTINED" : "2. Principal Key: active"}
      </text>
      <text x="550" y="126" fill={reviewActive ? "#64d2ff" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11">
        {reviewActive
          ? "3. OpenRouter >=85% (12/hr breaker)"
          : "3. Auto-Approve gate: ready"}
      </text>
      <text x="550" y="148" fill={reviewActive ? "#cce6ff" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="10.5">
        {reviewActive
          ? "Air-gapped / low-conf -> Human card"
          : "Actor: decision-ai:openrouter:<model>"}
      </text>
    </CycleFrame>
  );
}
