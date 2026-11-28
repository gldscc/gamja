import "./global.css";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { RootProvider } from "fumadocs-ui/provider/next";

export const metadata: Metadata = {
  title: { default: "Gamja Storage", template: "%s | Gamja Storage" },
  description:
    "Storage-Native Rust engine for S3, Kubernetes CSI Block, NFSv4, WebDAV, OCI Registry, and DynamoDB-compatible Tables with Auto-RAG Hybrid Vector Search.",
  icons: { icon: "/mark.svg" },
};

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen flex-col">
        <RootProvider search={{ options: { type: "static" } }}>
          {children}
        </RootProvider>
      </body>
    </html>
  );
}
