"use client";

import { useEffect, useRef, useState } from "react";

type Scene = "memory" | "journal" | "checkpoint" | "owners";

export function StorageScene({ scene, title }: { scene: Scene; title: string }) {
  const frame = useRef<HTMLIFrameElement>(null);
  const [height, setHeight] = useState(390);
  useEffect(() => {
    function resize(event: MessageEvent) {
      if (event.origin !== window.location.origin || event.source !== frame.current?.contentWindow) return;
      if (!event.data || event.data.type !== "gamja-scene-height") return;
      const size: unknown = event.data.height;
      if (typeof size === "number" && Number.isFinite(size)) setHeight(Math.max(155, Math.min(740, Math.ceil(size))));
    }
    window.addEventListener("message", resize);
    return () => window.removeEventListener("message", resize);
  }, []);
  return (
    <figure className="inline-scene">
      <iframe ref={frame} title={title} src={`/lab/?scene=${scene}`} loading="lazy" style={{ height }} />
      <figcaption>{title}</figcaption>
    </figure>
  );
}
