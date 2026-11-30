"use client";

import type { ReactNode } from "react";

export interface CycleStepInfo {
  title: string;
  summary: string;
  headline: string;
}

export type CycleSteps = [CycleStepInfo, CycleStepInfo, CycleStepInfo, CycleStepInfo];

interface CycleFrameProps {
  title: string;
  steps: CycleSteps;
  step: number;
  onStepChange: (next: number) => void;
  diagramLabel: string;
  children: ReactNode;
}

/** Interactive 4-step frame with header controls, SVG canvas, and clickable step selector. */
export function CycleFrame({
  title,
  steps,
  step,
  onStepChange,
  diagramLabel,
  children,
}: CycleFrameProps) {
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
