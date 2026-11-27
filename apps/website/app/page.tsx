import Link from "next/link";
import { EngineArt, ProtocolArt, SharedFilesArt, type Protocol } from "./components/storage-art";

const interfaces: ReadonlyArray<{
  protocol: Protocol;
  use: string;
  detail: string;
  anchor: string;
}> = [
  {
    protocol: "S3",
    use: "Object Storage",
    detail: "SigV4, multipart uploads, byte-range reads, checksums, conditional PUT, and shared Files buckets.",
    anchor: "s3-object-storage",
  },
  {
    protocol: "Block",
    use: "Kubernetes CSI Block",
    detail: "Raw Block PVCs over Linux blk-mq and kTLS, online lane relocation, and Redfish BMC power fencing.",
    anchor: "kubernetes-csi-block",
  },
  {
    protocol: "NFS",
    use: "NFSv4 Shared Files",
    detail: "NFSv4.0 over TCP with locking, lease/grace, FILE_SYNC durability, and shared S3 dataset access.",
    anchor: "nfsv4-shared-files",
  },
  {
    protocol: "WebDAV",
    use: "WebDAV Shares",
    detail: "Authenticated /dav/ access sharing the NFS/S3 namespace with OIDC tokens and persistent locks.",
    anchor: "webdav",
  },
  {
    protocol: "OCI",
    use: "OCI Container Registry",
    detail: "Distribution v1.1.1 push/pull, resumable blobs, SHA-256 digests, referrers, and repo-scoped RBAC.",
    anchor: "oci-container-registry",
  },
  {
    protocol: "Table",
    use: "DynamoDB Table & Hybrid Vector RAG",
    detail: "Atomic items with SPFresh RaBitQ4 + FastScan32, BM25/SPLADE Block-Max WAND, PreFilterExact, and ColBERT MaxSim.",
    anchor: "dynamodb-table-and-hybrid-vector-rag",
  },
];

export default function Home() {
  return (
    <div className="landing">
      <header className="site-nav shell">
        <Link className="brand" href="/">
          <img src="/mark.svg" width={28} height={30} alt="" />
          gamja<span>storage</span>
        </Link>
        <nav aria-label="Primary navigation">
          <a href="#interfaces">Interfaces</a>
          <a href="#principles">Architecture</a>
          <Link href="/docs/benchmarks/">Benchmarks</Link>
          <Link href="/docs/">Docs</Link>
        </nav>
      </header>

      <main>
        <section className="hero-band">
          <div className="hero shell">
            <div>
              <h1>
                Six interfaces.
                <br />
                One Rust engine.
              </h1>
              <p>
                Gamja is a distributed storage system written in Rust with zero external databases.
                Run S3, Kubernetes CSI Block, NFSv4, WebDAV, an OCI Registry, and DynamoDB-compatible
                Tables with Hybrid Vector RAG on one Micro-Store core.
              </p>
              <div className="hero-actions">
                <Link className="cta primary" href="/docs/quickstart/">
                  5-Minute Quickstart
                </Link>
                <Link className="inline-link" href="/docs/architecture/">
                  Read Architecture
                </Link>
              </div>
            </div>
            <SharedFilesArt />
          </div>
        </section>

        <section className="efficiency shell" aria-label="Measured numbers from main">
          <dl>
            <div>
              <dt>FastScan32 SIMD (dim=128)</dt>
              <dd>
                <strong>64.8</strong> ns/block
              </dd>
              <span className="metric-note">289.4 ns/block at dim=384</span>
            </div>
            <div>
              <dt>Placement Lookup (N=10k)</dt>
              <dd>
                <strong>142</strong> ns
              </dd>
              <span className="metric-note">O(log N) CRUSH/AnchorHash tree</span>
            </div>
            <div>
              <dt>Dense RaBitQ4 Search</dt>
              <dd>
                <strong>19,827</strong> QPS
              </dd>
              <span className="metric-note">2,048 seeded docs, p50 43.4 us, Recall@10 1.0</span>
            </div>
            <div>
              <dt>Prod Panics (.unwrap)</dt>
              <dd>
                <strong>0</strong> / 935 files
              </dd>
              <span className="metric-note">11-binary Cargo DAG isolated</span>
            </div>
          </dl>
        </section>

        <section id="interfaces" className="brand-section shell" aria-labelledby="interfaces-title">
          <h2 id="interfaces-title">Six protocols over one storage plane</h2>
          <p className="section-lead">
            Stateless protocol gateways handle client requests in Zone 1 and speak{" "}
            <code>GJRPC01</code> over QUIC/mTLS to stateful <code>gamja-agent</code> Micro-Stores
            in Zone 2. Deploy only the gateways your workloads use.
          </p>
          <div className="use-cases">
            {interfaces.map(({ protocol, use, detail, anchor }) => (
              <article key={protocol}>
                <ProtocolArt protocol={protocol} />
                <div>
                  <span className="protocol">{protocol}</span>
                  <h3>
                    <Link href={`/docs/interfaces/#${anchor}`}>
                      {use} <span aria-hidden="true">↗</span>
                    </Link>
                  </h3>
                  <p>{detail}</p>
                </div>
              </article>
            ))}
          </div>
        </section>

        <section id="principles" className="brand-section shell" aria-labelledby="principles-title">
          <h2 id="principles-title">How Gamja stays small and predictable</h2>
          <dl className="principles">
            <div>
              <dt>
                <EngineArt concept="index" />
                11-binary MSA + strict DAG boundaries
              </dt>
              <dd>
                Control (<code>:7443</code> Raft, <code>k=32</code> tree, built-in CA) is isolated
                from Data (<code>:7000</code> <code>GJRPC01</code> QUIC/TCP, <code>P0/P1/P2</code>{" "}
                QoS). Gateways and the React 19 + shadcn/ui <code>gamja-console</code> (strict{" "}
                <code>script-src &apos;self&apos;; style-src &apos;self&apos;</code> CSP) hold zero
                disk state or LLM keys and restart without interrupting <code>gamja-agent</code>.
              </dd>
            </div>
            <div>
              <dt>
                <EngineArt concept="dedup" />
                Per-disk Micro-Stores + Auto EC
              </dt>
              <dd>
                Each physical disk owns an isolated COW <code>volume::Store</code> without
                cross-disk mutexes. Hot quorum writes tier to Cold <code>LRC(12,2,2)</code>{" "}
                erasure segments with FastCDC and Zstd.
              </dd>
            </div>
            <div>
              <dt>
                <EngineArt concept="commit" />
                OverlayWal RPO=0 + 2-plane AI Ops
              </dt>
              <dd>
                Writes flush body and approval proof before ACK, then checkpoint asynchronously.
                Built-in <code>_gamja_ops</code>, CloudEvents hooks, and optional 2-plane{" "}
                <code>gamja-autopilot</code> (<code>:8082</code>: pure-Rust Native Decision AI +
                on-demand LLM Admin Pilot) isolate AI Ops and LLM egress.
              </dd>
            </div>
          </dl>
          <Link href="/docs/architecture/" className="inline-link">
            Explore storage engine internals and interactive scenes →
          </Link>
        </section>
      </main>

      <footer className="shell site-footer">
        <span>Gamja Storage</span>
        <nav aria-label="Footer navigation">
          <Link href="/docs/quickstart/">Quickstart</Link>
          <Link href="/docs/operations/">Operations</Link>
          <Link href="/docs/lab/">Dev &amp; Chaos Lab</Link>
          <Link href="/docs/">Documentation</Link>
        </nav>
      </footer>
    </div>
  );
}
