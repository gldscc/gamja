import "./global.css";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { RootProvider } from "fumadocs-ui/provider/next";

export const metadata: Metadata = {
  title: { default: "Gamja Storage", template: "%s | Gamja Storage" },
  description: "가볍고 빠른 Rust 스토리지 엔진. S3 객체, NFS 파일, Block 볼륨, OCI 레지스트리.",
  icons: { icon: "/mark.svg" },
};

export default function Layout({ children }: { children: ReactNode }) {
  return <html lang="ko" suppressHydrationWarning>
    <body className="flex min-h-screen flex-col">
      <RootProvider search={{ options: { type: "static" } }} i18n={{ locale: "ko", translations: { "Search": "문서 검색", "On this page": "이 페이지에서", "No results found": "검색 결과 없음" } }}>{children}</RootProvider>
    </body>
  </html>;
}
