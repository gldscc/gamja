export function PlatformEssentials() {
  return (
    <section className="g-cap-band">
      <div className="g-container">
        <div className="g-band-header g-band-header-tight reveal">
          <h2>And everything else to run production cleanly.</h2>
          <p>
            Kubernetes block volumes, shared team access, enterprise SSO, and quiet Decision AI
            built straight in.
          </p>
        </div>

        <div className="g-cap-grid">
          <div className="g-cap-item reveal">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <rect x="4" y="4" width="7" height="7" rx="1.5" />
              <rect x="13" y="4" width="7" height="7" rx="1.5" />
              <rect x="4" y="13" width="7" height="7" rx="1.5" />
              <rect x="13" y="13" width="7" height="7" rx="1.5" />
            </svg>
            <h3>Kubernetes CSI Block &amp; Fencing</h3>
            <p>
              Persistent raw block PVCs over Linux blk-mq and kTLS with online lane relocation,
              instant snapshots, Redfish BMC power fencing, Helm charts, and Docker Compose.
            </p>
          </div>

          <div className="g-cap-item reveal d1">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M4 7h16M4 12h16M4 17h10" />
            </svg>
            <h3>WebDAV, Cold LRC &amp; Scrubbing</h3>
            <p>
              Browser and desktop /dav/ shares over the same namespace, paired with automatic cold
              LRC(12,2,2) parity and continuous background bit-rot repair.
            </p>
          </div>

          <div className="g-cap-item reveal">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4z" />
            </svg>
            <h3>Live SSO, RBAC &amp; BLAKE3 Audit</h3>
            <p>
              Configure OIDC, SAML 2.0, and SCIM 2.0 directory sync without restarts, issue
              short-lived STS keys, run automatic mTLS CA, and verify tamper-evident BLAKE3 logs.
            </p>
          </div>

          <div className="g-cap-item reveal d1">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="12" r="9" />
              <path d="M12 8v4l3 2" />
            </svg>
            <h3>Console, Webhooks &amp; Quiet Decision AI</h3>
            <p>
              Separate Admin and User web consoles, Slack/PagerDuty/DLQ webhooks, and 0%-idle
              Decision AI combining 0 ms pure-Rust Tier-0/1 rules with Tier-2 evidence dossiers and
              OpenRouter Auto-Approve with air-gapped human fallback.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
