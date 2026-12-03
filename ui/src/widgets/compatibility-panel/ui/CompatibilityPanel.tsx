import { CompatibilityList } from "@/entities/linux-app";

export function CompatibilityPanel() {
  return (
    <section className="panel" aria-labelledby="compatibility-heading">
      <div className="panel__heading">
        <div>
          <p className="eyebrow">ABI boundary</p>
          <h2 id="compatibility-heading">Linux 앱 호환 범위</h2>
          <p>실행 경로를 아키텍처별로 구분합니다.</p>
        </div>
      </div>
      <CompatibilityList />
    </section>
  );
}

