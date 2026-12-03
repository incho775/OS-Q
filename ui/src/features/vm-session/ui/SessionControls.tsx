import { useState } from "react";

import { Button } from "@/shared/ui";

type PreviewAction = "ready" | "start" | "stop";

const actionMessage: Record<PreviewAction, string> = {
  ready: "실제 제어는 VM 상태 채널 연결 후 활성화됩니다.",
  start: "시작 요청을 미리 보았습니다. 터미널에서는 make run을 사용하세요.",
  stop: "종료 요청을 미리 보았습니다. 게스트에서 shutdown을 실행하세요.",
};

export function SessionControls() {
  const [action, setAction] = useState<PreviewAction>("ready");

  return (
    <div>
      <div className="button-row" aria-label="머신 세션 제어 프리뷰">
        <Button onClick={() => setAction("start")}>머신 시작</Button>
        <Button variant="quiet" onClick={() => setAction("stop")}>
          안전하게 종료
        </Button>
      </div>
      <p className="session-note" aria-live="polite">
        {actionMessage[action]}
      </p>
    </div>
  );
}

