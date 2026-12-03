import { FormEvent, useEffect, useId, useRef, useState } from "react";

import { Icon } from "./Icon";
import "./window-set.css";

export type WindowSetGroup = "Architecture" | "Build" | "Review";

type WindowSetProps = {
  group: WindowSetGroup;
  documentName: string;
  onDocumentChange: (name: string) => void;
  terminalOpen: boolean;
  onTerminalChange: (open: boolean) => void;
  onOpenProject: () => void;
};

type DocumentContent = {
  group: WindowSetGroup;
  title: string;
  summary: string;
  kind: "architecture" | "readme" | "makefile" | "testing" | "compatibility";
};

export const documents: Record<string, DocumentContent> = {
  "architecture.md": {
    group: "Architecture",
    title: "Architecture",
    summary: "A Debian guest on Apple Silicon.",
    kind: "architecture",
  },
  "README.md": {
    group: "Architecture",
    title: "OS-Q",
    summary: "A compact ARM64 developer system with an inspectable runtime.",
    kind: "readme",
  },
  Makefile: {
    group: "Build",
    title: "Build targets",
    summary: "Repeatable entry points for the image and virtual machine.",
    kind: "makefile",
  },
  "testing.md": {
    group: "Review",
    title: "Testing",
    summary: "Evidence stays attached to every build and boot stage.",
    kind: "testing",
  },
  "compatibility.md": {
    group: "Review",
    title: "Compatibility",
    summary: "Supported applications are explicit about architecture and ABI.",
    kind: "compatibility",
  },
};

export const groupDocuments: Record<WindowSetGroup, readonly string[]> = {
  Architecture: ["architecture.md", "README.md"],
  Build: ["Makefile", "README.md"],
  Review: ["testing.md", "compatibility.md"],
};

function DocumentBody({ content }: { content: DocumentContent }) {
  if (content.kind === "architecture") {
    return (
      <>
        <div className="window-set__architecture" aria-label="OS-Q architecture">
          <div><Icon name="cpu" /><span>Host</span></div>
          <Icon name="arrow" />
          <div><Icon name="layers" /><span>VM</span></div>
          <Icon name="arrow" />
          <div><Icon name="globe" /><span>Guest</span></div>
        </div>
        <p>A macOS host runs the OS-Q Debian guest on Apple Silicon. Apple Virtualization provides isolation and device access.</p>
      </>
    );
  }

  if (content.kind === "readme") {
    return (
      <>
        <p>OS-Q pairs ordinary Debian tools with a small, reproducible virtual machine.</p>
        <div className="window-set__commands">
          <code>make preflight</code>
          <code>make build</code>
          <code>make desktop</code>
        </div>
      </>
    );
  }

  if (content.kind === "makefile") {
    return (
      <div className="window-set__targets">
        <div><Icon name="check" /><span><strong>preflight</strong>Check host requirements</span></div>
        <div><Icon name="box" /><span><strong>build</strong>Create the signed image</span></div>
        <div><Icon name="monitor" /><span><strong>desktop</strong>Open the graphical guest</span></div>
      </div>
    );
  }

  if (content.kind === "testing") {
    return (
      <div className="window-set__checklist">
        <p><Icon name="check" /><span>Contracts and repository signatures</span></p>
        <p><Icon name="check" /><span>Guest boot and SSH lifecycle</span></p>
        <p><Icon name="check" /><span>Compatibility and performance evidence</span></p>
      </div>
    );
  }

  return (
    <div className="window-set__compatibility">
      <div><span>Debian 13 packages</span><strong>native arm64</strong></div>
      <div><span>Linux ELF</span><strong>glibc arm64</strong></div>
      <div><span>Selected CLI tools</span><strong>optional x86_64</strong></div>
    </div>
  );
}

function Terminal({ group, onClose }: { group: WindowSetGroup; onClose: () => void }) {
  const [command, setCommand] = useState("");
  const [lines, setLines] = useState<string[]>(["$ uname -m", "aarch64"]);
  const inputId = useId();
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const output = outputRef.current;
    if (output) output.scrollTop = output.scrollHeight;
  }, [lines]);

  function runCommand(event: FormEvent) {
    event.preventDefault();
    const value = command.trim();
    if (!value) return;

    if (value === "clear") {
      setLines([]);
    } else {
      const output = new Map<string, string>([
        ["help", "Commands: help, pwd, ls, uname -m, make build, clear"],
        ["pwd", "/run/osq/project"],
        ["ls", group === "Review" ? "docs  tests  README.md" : "docs  scripts  ui  vm-runner  Makefile"],
        ["uname -m", "aarch64"],
        ["make build", "Preview only — host commands are never executed here."],
      ]);
      setLines((current) => [...current, `$ ${value}`, output.get(value) ?? `command not available: ${value}`]);
    }
    setCommand("");
  }

  return (
    <section className="window-set__terminal" aria-label={`${group} terminal`}>
      <header>
        <span><Icon name="terminal" />Preview terminal</span>
        <button type="button" onClick={onClose} aria-label="Close terminal"><Icon name="close" /></button>
      </header>
      <div ref={outputRef} className="window-set__terminal-output" aria-live="polite">
        {lines.map((line, index) => <div key={`${index}-${line}`}>{line}</div>)}
      </div>
      <form onSubmit={runCommand}>
        <label htmlFor={inputId}>$</label>
        <input
          id={inputId}
          value={command}
          onChange={(event) => setCommand(event.target.value)}
          aria-label="Terminal command"
          autoComplete="off"
          spellCheck={false}
        />
      </form>
    </section>
  );
}

export function WindowSet({
  group,
  documentName,
  onDocumentChange,
  terminalOpen,
  onTerminalChange,
  onOpenProject,
}: WindowSetProps) {
  const availableDocuments = groupDocuments[group];
  const activeName = availableDocuments.includes(documentName) ? documentName : availableDocuments[0];
  const content = documents[activeName];

  return (
    <section className="window-set" aria-label={`${group} window set`}>
      <div className="window-set__label"><Icon name="panel" />{group}</div>
      <article className="window-set__document">
        <header className="window-set__titlebar">
          <span><Icon name="file" />{activeName}</span>
          <span className="window-set__mode"><Icon name="book" />{activeName === "Makefile" ? "Build preview" : "Markdown preview"}</span>
        </header>
        <div className="window-set__toolbar">
          <button type="button" onClick={onOpenProject}><Icon name="back" />Open project</button>
          <span className="window-set__read-only">Read only</span>
          <button type="button" onClick={() => onTerminalChange(!terminalOpen)}>
            <Icon name="terminal" />{terminalOpen ? "Hide terminal" : "Open terminal"}
          </button>
        </div>
        <div className="window-set__workspace">
          <nav className="window-set__tree" aria-label={`${group} documents`}>
            <p><Icon name="folder" />{group === "Review" ? "docs" : "project"}</p>
            {availableDocuments.map((name) => (
              <button
                type="button"
                key={name}
                aria-current={name === activeName ? "page" : undefined}
                onClick={() => onDocumentChange(name)}
              >
                <Icon name={name === "Makefile" ? "code" : "file"} />{name}
              </button>
            ))}
          </nav>
          <div className="window-set__page">
            <h1>{content.title}</h1>
            <p className="window-set__summary">{content.summary}</p>
            <DocumentBody content={content} />
          </div>
        </div>
      </article>
      {terminalOpen && <Terminal group={group} onClose={() => onTerminalChange(false)} />}
    </section>
  );
}
