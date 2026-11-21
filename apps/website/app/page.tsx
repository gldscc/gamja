import Link from "next/link";
import { EngineArt, ProtocolArt, SharedFilesArt } from "./components/storage-art";

const interfaces = [
  { protocol: "S3", use: "앱의 데이터와 백업", detail: "SigV4, 멀티파트 업로드, 범위 읽기, 조건부 PUT", anchor: "s3-객체" },
  { protocol: "NFS", use: "서버가 함께 쓰는 폴더", detail: "NFSv4.0, 파일 잠금, 동기 쓰기", anchor: "nfs-파일" },
  { protocol: "Block", use: "오프셋으로 접근하는 볼륨", detail: "Native Block RPC, 범위 읽기·쓰기, FLUSH", anchor: "block-볼륨" },
  { protocol: "OCI", use: "빌드한 컨테이너 이미지", detail: "Registry push·pull, 재개 가능한 업로드, 태그·referrers", anchor: "oci-레지스트리" },
] as const;

export default function Home() {
  return <div className="landing">
    <header className="site-nav shell">
      <Link className="brand" href="/">
        <img src="/mark.svg" width={28} height={30} alt="" />gamja<span>storage</span>
      </Link>
      <nav aria-label="주요 페이지"><a href="#features">기능</a><Link href="/docs/">문서</Link></nav>
    </header>
    <main>
      <section className="hero-band">
        <div className="hero shell">
          <div>
            <h1>가볍고 빠른<br/>스토리지 엔진</h1>
            <p>감자는 메모리와 디스크 쓰기를 아끼도록 설계한 Rust 저장 엔진입니다. S3 객체, NFS 파일, 블록 볼륨, OCI 이미지를 저장합니다.</p>
            <div className="hero-actions"><Link className="cta primary" href="/docs/interfaces/">접속 방식 보기</Link><Link className="inline-link" href="/docs/architecture/">저장 엔진 보기</Link></div>
          </div>
          <SharedFilesArt />
        </div>
      </section>

      <section className="efficiency shell" aria-label="메모리 사용량">
        <dl>
          <div>
            <dt>유휴 시 최대 RSS</dt>
            <dd><strong>17.6</strong> MiB</dd>
          </div>
          <div>
            <dt>혼합 부하 최대 RSS</dt>
            <dd><strong>24.2</strong> MiB</dd>
          </div>
        </dl>
      </section>

      <section id="features" className="brand-section shell" aria-labelledby="features-title">
        <h2 id="features-title">데이터를 어떻게 사용할 건가요?</h2>
        <div className="use-cases">
          {interfaces.map(({protocol, use, detail, anchor}) => <article key={protocol}>
            <ProtocolArt protocol={protocol} />
            <div>
              <span className="protocol">{protocol}</span>
              <h3><Link href={`/docs/interfaces/#${anchor}`}>{use} <span aria-hidden="true">↗</span></Link></h3>
              <p>{detail}</p>
            </div>
          </article>)}
        </div>
      </section>

      <section id="principles" className="brand-section shell" aria-labelledby="principles-title">
        <h2 id="principles-title">감자가 자원을 아끼는 방식</h2>
        <dl className="principles">
          <div><dt><EngineArt concept="index" />전체 인덱스를 디스크에</dt><dd>청크 인덱스는 디스크에 두고 자주 쓰는 페이지만 캐시합니다. 요청 버퍼와 대기 작업에도 예산을 둡니다.</dd></div>
          <div><dt><EngineArt concept="dedup" />같은 청크는 한 번 저장</dt><dd>테넌트 안에서 청크 중복을 확인해 재사용하고, 새 청크는 압축이 공간을 줄일 때만 압축본으로 기록합니다.</dd></div>
          <div><dt><EngineArt concept="commit" />승인은 복구 가능한 시점에</dt><dd>저널 경로는 본문과 승인 증거를 영속화한 뒤 성공을 응답합니다. 체크포인트를 후속 작업으로 분리합니다.</dd></div>
        </dl>
        <Link href="/docs/architecture/" className="inline-link">쓰기·복구·장치 배치 살펴보기</Link>
      </section>
    </main>
    <footer className="shell site-footer"><span>Gamja Storage</span><Link href="/docs/">제품 문서</Link></footer>
  </div>;
}
