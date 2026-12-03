export interface BootStage {
  id: string;
  name: string;
  elapsed: string;
  status: "complete" | "waiting";
}

export interface Machine {
  name: string;
  state: "preview" | "running" | "stopped";
  architecture: "arm64";
  memory: string;
  bootStages: readonly BootStage[];
}

