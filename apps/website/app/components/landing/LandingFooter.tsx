import Link from "next/link";

export function LandingFooter() {
  return (
    <footer className="g-footer">
      <div className="g-container g-footer-inner">
        <span>Gamja Storage · 100% Free &amp; Open Source</span>
        <nav className="g-footer-nav" aria-label="Footer navigation">
          <Link href="/">Overview</Link>
          <Link href="/docs/">Documentation</Link>
          <Link href="/docs/quickstart/">Quickstart</Link>
          <Link href="/docs/benchmarks/">Benchmarks</Link>
          <Link href="/docs/architecture/">Architecture</Link>
        </nav>
      </div>
    </footer>
  );
}
