import { CompatibilityPanel } from "@/widgets/compatibility-panel";
import { DeveloperWorkspace } from "@/widgets/developer-workspace";
import { SystemOverview } from "@/widgets/system-overview";

export function WorkspacePage() {
  return (
    <div className="shell">
      <div className="shell__frame">
        <header className="shell__header">
          <div className="brand" aria-label="OS-Q Developer Console">
            <span className="brand__mark">OS—Q</span>
            <span className="brand__version">0.1.0-dev · arm64</span>
          </div>
          <span className="preview-flag">Preview data</span>
        </header>

        <main className="shell__workspace">
          <SystemOverview />
          <section className="workbench" aria-labelledby="workspace-title">
            <div className="workbench__intro">
              <div>
                <p className="eyebrow">Developer machine / Apple Virtualization</p>
                <h1 id="workspace-title">부팅부터 호환성까지, 한 화면에서.</h1>
                <p className="lede">
                  OS-Q는 Debian 13과 glibc를 기반으로 Linux 개발 도구를 그대로 가져옵니다.
                  현재 화면은 런너 상태 채널이 연결되기 전의 구조·디자인 프리뷰입니다.
                </p>
              </div>
            </div>

            <div className="workbench__grid">
              <CompatibilityPanel />
              <DeveloperWorkspace />
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}

