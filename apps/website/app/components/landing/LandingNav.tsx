"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

export function LandingNav() {
  const [atTop, setAtTop] = useState(true);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    function syncNav() {
      const hero = document.getElementById("landing-hero");
      const threshold = hero ? Math.max(24, hero.offsetHeight - 60) : 24;
      setAtTop(window.scrollY < threshold);
    }

    syncNav();
    window.addEventListener("scroll", syncNav, { passive: true });
    window.addEventListener("resize", syncNav, { passive: true });
    return () => {
      window.removeEventListener("scroll", syncNav);
      window.removeEventListener("resize", syncNav);
    };
  }, []);

  return (
    <header className={`g-nav${atTop ? " is-at-top" : ""}`}>
      <div className="g-nav-inner">
        <Link className="g-brand-mark" href="/" onClick={() => setMenuOpen(false)}>
          <svg viewBox="0 0 40 44" aria-hidden="true">
            <path
              fillRule="evenodd"
              d="M26.2 3.6C33.1 5.3 37.8 12.5 36.2 19.4C35.3 23.5 32.3 26.1 30.2 30.1C27.7 35.1 24.2 39.8 18.5 40.1C11.1 40.6 4.2 35.1 3.7 28C3.3 22 6.1 17.3 10.3 13.6C15.2 9.2 18.9 1.7 26.2 3.6ZM25.6 13.6C25.2 13.1 25.3 12.3 25.9 11.9C26.5 11.4 27.3 11.4 27.7 11.9C28.2 12.4 28 13.2 27.4 13.7C26.8 14.2 26 14.1 25.6 13.6ZM13 21.2C12.5 20.8 12.4 20 12.9 19.3C13.4 18.7 14.2 18.5 14.7 18.9C15.3 19.3 15.3 20.2 14.8 20.8C14.3 21.4 13.6 21.6 13 21.2ZM21.1 30.9C20.4 30.5 20.2 29.6 20.7 28.8C21.1 28.1 22 27.9 22.7 28.3C23.4 28.7 23.6 29.6 23.1 30.4C22.7 31.1 21.8 31.4 21.1 30.9Z"
            />
          </svg>
          <span>Gamja</span>
        </Link>

        <nav className="g-nav-links" aria-label="Primary">
          <Link href="/" aria-current="page">
            Overview
          </Link>
          <Link href="/docs/">Documentation</Link>
        </nav>

        <div className="g-nav-right">
          <Link className="g-nav-cta" href="/docs/quickstart/">
            Get Started
          </Link>
          <button
            type="button"
            className="g-nav-toggle"
            aria-expanded={menuOpen}
            aria-controls="g-mobile-menu"
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            <svg viewBox="0 0 20 20" aria-hidden="true">
              {menuOpen ? (
                <path d="M5 5l10 10M15 5L5 15" />
              ) : (
                <path d="M3 6h14M3 10h14M3 14h14" />
              )}
            </svg>
          </button>
        </div>
      </div>

      {menuOpen && (
        <div id="g-mobile-menu" className="g-mobile-menu">
          <nav aria-label="Mobile navigation">
            <Link href="/" aria-current="page" onClick={() => setMenuOpen(false)}>
              Overview
            </Link>
            <Link href="/docs/" onClick={() => setMenuOpen(false)}>
              Documentation
            </Link>
            <Link
              className="g-mobile-cta"
              href="/docs/quickstart/"
              onClick={() => setMenuOpen(false)}
            >
              Get Started
            </Link>
          </nav>
        </div>
      )}
    </header>
  );
}
