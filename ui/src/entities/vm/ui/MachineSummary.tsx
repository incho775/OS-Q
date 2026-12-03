import { previewMachine } from "../model/preview-machine";

export function MachineSummary() {
  return (
    <>
      <section className="machine-card" aria-label="머신 요약">
        <div className="machine-card__state" role="status">
          <span className="state-dot" aria-hidden="true" />
          프리뷰 준비됨
        </div>
        <dl className="machine-card__facts">
          <div>
            <dt>Machine</dt>
            <dd>{previewMachine.name}</dd>
          </div>
          <div>
            <dt>Architecture</dt>
            <dd>{previewMachine.architecture}</dd>
          </div>
          <div>
            <dt>Memory</dt>
            <dd>{previewMachine.memory}</dd>
          </div>
          <div>
            <dt>Disk</dt>
            <dd>disposable</dd>
          </div>
        </dl>
      </section>

      <section aria-labelledby="boot-trace-heading">
        <h2 id="boot-trace-heading">Boot trace</h2>
        <p className="status-rail__copy">최근 검증된 G005 부팅 흐름을 예시로 표시합니다.</p>
        <ol className="boot-trace">
          {previewMachine.bootStages.map((stage) => (
            <li className="boot-trace__item" key={stage.id}>
              <span className="boot-trace__mark" aria-hidden="true" />
              <span className="boot-trace__name">{stage.name}</span>
              <span className="boot-trace__time">{stage.elapsed}</span>
            </li>
          ))}
        </ol>
      </section>
    </>
  );
}

