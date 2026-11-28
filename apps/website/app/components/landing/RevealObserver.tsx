"use client";

import { useEffect } from "react";

export function RevealObserver() {
  useEffect(() => {
    if (
      typeof window === "undefined" ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches ||
      !("IntersectionObserver" in window)
    ) {
      return;
    }

    const targets = Array.from(document.querySelectorAll<HTMLElement>(".landing-page .reveal"));
    if (targets.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.remove("is-hidden");
            observer.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.08 }
    );

    const foldThreshold = window.innerHeight * 0.92;
    for (const el of targets) {
      if (el.getBoundingClientRect().top > foldThreshold) {
        el.classList.add("is-hidden");
        observer.observe(el);
      }
    }

    return () => observer.disconnect();
  }, []);

  return null;
}
