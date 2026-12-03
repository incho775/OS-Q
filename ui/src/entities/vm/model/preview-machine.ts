import type { Machine } from "./types";

export const previewMachine: Machine = {
  name: "osq-m1",
  state: "preview",
  architecture: "arm64",
  memory: "768 MiB",
  bootStages: [
    { id: "verify", name: "아티팩트 검증", elapsed: "0.2s", status: "complete" },
    { id: "kernel", name: "커널 시작", elapsed: "0.8s", status: "complete" },
    { id: "system", name: "systemd 서비스", elapsed: "2.1s", status: "complete" },
    { id: "login", name: "로그인 준비", elapsed: "3.5s", status: "complete" },
  ],
};

