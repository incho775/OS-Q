import { useState } from "react";

interface CopyCommandButtonProps {
  command: string;
}

export function CopyCommandButton({ command }: CopyCommandButtonProps) {
  const [copied, setCopied] = useState(false);

  async function copyCommand() {
    await navigator.clipboard.writeText(command);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  }

  return (
    <button type="button" onClick={copyCommand} aria-live="polite">
      {copied ? "복사됨" : "명령 복사"}
    </button>
  );
}

