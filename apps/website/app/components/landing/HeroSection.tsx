import Link from "next/link";

export function HeroSection() {
  return (
    <section id="landing-hero" className="g-hero">
      <div className="g-hero-backdrop" aria-hidden="true">
        <svg viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice">
          <g className="g-bg-drift">
            <g className="g-bg-ring-a" opacity="0.22">
              <circle
                cx="720"
                cy="450"
                r="220"
                fill="none"
                stroke="rgba(255,255,255,0.22)"
                strokeWidth="1"
                strokeDasharray="6 10"
              />
              <circle
                cx="720"
                cy="450"
                r="340"
                fill="none"
                stroke="rgba(255,255,255,0.14)"
                strokeWidth="1"
              />
              <circle
                cx="720"
                cy="450"
                r="470"
                fill="none"
                stroke="rgba(255,255,255,0.1)"
                strokeWidth="1"
                strokeDasharray="2 14"
              />
            </g>
            <g className="g-bg-ring-b" opacity="0.18">
              <circle
                cx="720"
                cy="450"
                r="280"
                fill="none"
                stroke="rgba(255,255,255,0.16)"
                strokeWidth="1"
                strokeDasharray="24 42"
              />
              <circle
                cx="720"
                cy="450"
                r="590"
                fill="none"
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="1"
                strokeDasharray="40 80"
              />
            </g>
            <g stroke="rgba(255,255,255,0.06)" strokeWidth="1">
              <line x1="0" y1="210" x2="1440" y2="210" />
              <line x1="0" y1="330" x2="1440" y2="330" />
              <line x1="0" y1="450" x2="1440" y2="450" />
              <line x1="0" y1="570" x2="1440" y2="570" />
              <line x1="0" y1="690" x2="1440" y2="690" />
            </g>
            <g
              fill="none"
              stroke="rgba(255,255,255,0.34)"
              strokeWidth="1.2"
              strokeLinecap="round"
            >
              <line className="g-bg-pulse-line" x1="0" y1="210" x2="1440" y2="210" />
              <line className="g-bg-pulse-line d2" x1="1440" y1="330" x2="0" y2="330" />
              <line className="g-bg-pulse-line d3" x1="0" y1="570" x2="1440" y2="570" />
              <line className="g-bg-pulse-line d4" x1="1440" y1="690" x2="0" y2="690" />
            </g>
          </g>
        </svg>
      </div>

      <div className="g-hero-foreground">
        <h1>
          <span className="g-h-line">
            <span className="g-h-word">Storage-Native.</span>
          </span>
          <span className="g-h-line g-sub-display">
            <span className="g-h-word g-h-sheen w2">S3,</span>{" "}
            <span className="g-h-word g-h-sheen w2">Block,</span>{" "}
            <span className="g-h-word g-h-sheen w3">Files,</span>{" "}
            <span className="g-h-word g-h-sheen w4">and</span>{" "}
            <span className="g-h-word g-h-sheen w4">AI</span>{" "}
            <span className="g-h-word g-h-sheen w4">Vector.</span>
          </span>
        </h1>
        <p className="g-hero-sub">
          Branch terabytes in under 1 ms, mount S3 straight on GPUs, and auto-index files for RAG.
          100% Free &amp; Open Source Rust.
        </p>
        <div className="g-hero-actions">
          <Link className="g-pill-btn" href="/docs/quickstart/">
            Deploy in 5 minutes
          </Link>
          <Link className="g-chevron-link" href="/docs/architecture/">
            Read architecture ›
          </Link>
        </div>
      </div>
    </section>
  );
}
