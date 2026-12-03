import { SessionControls } from "@/features/vm-session";
import { MachineSummary } from "@/entities/vm";

export function SystemOverview() {
  return (
    <aside className="status-rail" aria-labelledby="machine-heading">
      <p className="eyebrow">Machine 01</p>
      <h2 id="machine-heading">개발 머신</h2>
      <p className="status-rail__copy">읽기 전용 베이스 디스크 위에서 실행되는 일회성 세션입니다.</p>
      <MachineSummary />
      <SessionControls />
    </aside>
  );
}

