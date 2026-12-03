import { CopyCommandButton } from "@/features/copy-command";
import { PRODUCT } from "@/shared/config";

export function DeveloperWorkspace() {
  return (
    <section className="panel" aria-labelledby="project-heading">
      <div className="panel__heading">
        <div>
          <p className="eyebrow">Shared workspace</p>
          <h2 id="project-heading">프로젝트 연결</h2>
          <p>호스트 소스는 읽기 전용 VirtioFS 경계로 공유합니다.</p>
        </div>
      </div>

      <dl className="project-facts">
        <div>
          <dt className="data-label">Guest mount</dt>
          <dd>/run/osq/project</dd>
        </div>
        <div>
          <dt className="data-label">Transport</dt>
          <dd>VirtioFS · ro</dd>
        </div>
        <div>
          <dt className="data-label">Host</dt>
          <dd>{PRODUCT.host}</dd>
        </div>
      </dl>

      <div className="command-block">
        <code>{PRODUCT.runCommand}</code>
        <CopyCommandButton command={PRODUCT.runCommand} />
      </div>
    </section>
  );
}

