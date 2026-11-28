"use client";

import { useState } from "react";

type BranchMode = "prod" | "exp" | "past";

const BRANCH_STATES: Record<
  BranchMode,
  {
    label: string;
    stat: string;
    midText: string;
    topOpacity: number;
    topText: string;
    topTextFill: string;
    topTextOpacity: number;
  }
> = {
  prod: {
    label: "prod",
    stat: "prod · 10 TB live · 0 B copy overhead",
    midText: "prod pointer (live)",
    topOpacity: 0.16,
    topText: "no branch delta",
    topTextFill: "#0071e3",
    topTextOpacity: 0.55,
  },
  exp: {
    label: "exp-rag",
    stat: "exp-rag · < 1 ms branch create · isolated delta only",
    midText: "shared prod base (0 B copied)",
    topOpacity: 0.96,
    topText: "exp-rag delta overlay",
    topTextFill: "#ffffff",
    topTextOpacity: 1,
  },
  past: {
    label: "t - 3 min",
    stat: "time-travel · instant point-in-time read · 0 restore wait",
    midText: "immutable historical generation",
    topOpacity: 0.55,
    topText: "read-only view @ t - 3m",
    topTextFill: "#ffffff",
    topTextOpacity: 1,
  },
};

export function BranchStage() {
  const [mode, setMode] = useState<BranchMode>("prod");
  const current = BRANCH_STATES[mode];

  return (
    <div className="g-branch-stage reveal">
      <div className="g-branch-copy">
        <h3>Branch terabytes. Copy zero bytes.</h3>
        <p>
          Fork production buckets, tables, vectors, or block volumes like Git branches. Run safe
          experiments, compare diffs, or query any past second without waiting for restores.
        </p>
        <div className="g-light-segment" role="group" aria-label="Branch state">
          {(["prod", "exp", "past"] as const).map((key) => (
            <button
              key={key}
              type="button"
              aria-pressed={mode === key}
              onClick={() => setMode(key)}
            >
              {BRANCH_STATES[key].label}
            </button>
          ))}
        </div>
        <div className="g-branch-stat-line" aria-live="polite">
          {current.stat}
        </div>
      </div>

      <div className="g-layer-visual">
        <svg viewBox="0 0 480 226" role="img" aria-label="Zero-copy branch layers">
          <defs>
            <linearGradient id="g-base-layer" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#1d1d1f" />
              <stop offset="100%" stopColor="#3a3a40" />
            </linearGradient>
            <linearGradient id="g-delta-layer" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#0071e3" />
              <stop offset="100%" stopColor="#409cff" />
            </linearGradient>
          </defs>
          <polygon points="240,114 436,156 240,202 44,156" fill="url(#g-base-layer)" />
          <text
            x="240"
            y="163"
            fill="#ffffff"
            fontFamily="-apple-system, Inter, sans-serif"
            fontSize="13"
            fontWeight="500"
            textAnchor="middle"
          >
            Shared Immutable Chunks
          </text>
          <polygon
            points="240,72 416,110 240,150 64,110"
            fill="#e8e8ed"
            stroke="#ffffff"
            strokeWidth="1.5"
          />
          <text
            x="240"
            y="115"
            fill="#1d1d1f"
            fontFamily="-apple-system, Inter, sans-serif"
            fontSize="13"
            fontWeight="600"
            textAnchor="middle"
          >
            {current.midText}
          </text>
          <polygon
            points="240,26 380,58 240,92 100,58"
            fill="url(#g-delta-layer)"
            opacity={current.topOpacity}
            className="g-slab-transition"
          />
          <text
            x="240"
            y="63"
            fill={current.topTextFill}
            fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
            fontSize="12"
            fontWeight="500"
            textAnchor="middle"
            opacity={current.topTextOpacity}
          >
            {current.topText}
          </text>
        </svg>
      </div>
    </div>
  );
}
