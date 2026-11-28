import { BentoGrid } from "./components/landing/BentoGrid";
import { BranchStage } from "./components/landing/BranchStage";
import { HeroSection } from "./components/landing/HeroSection";
import { LandingFooter } from "./components/landing/LandingFooter";
import { LandingNav } from "./components/landing/LandingNav";
import { PlatformEssentials } from "./components/landing/PlatformEssentials";
import { ProofBand } from "./components/landing/ProofBand";
import { RevealObserver } from "./components/landing/RevealObserver";

export default function Home() {
  return (
    <div className="landing-page">
      <RevealObserver />
      <LandingNav />
      <main>
        <HeroSection />
        <section className="g-product-band">
          <div className="g-container">
            <div className="g-band-header reveal">
              <h2>Everything shares one pool. So copies disappear.</h2>
              <p>
                S3 objects, NFSv4 files, OCI images, DynamoDB tables, and hybrid vectors run on one
                copy-on-write core.
              </p>
            </div>
            <BranchStage />
            <BentoGrid />
          </div>
        </section>
        <PlatformEssentials />
        <ProofBand />
      </main>
      <LandingFooter />
    </div>
  );
}
