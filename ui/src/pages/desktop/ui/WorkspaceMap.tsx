import { useState, type FormEvent } from "react";
import { documents, groupDocuments, type WindowSetGroup } from "./WindowSet";

import "./workspace-map.css";

type ThumbnailState = { documentName: string; terminalOpen: boolean };

interface Workspace {
  id: number;
  name: string;
  group: WindowSetGroup;
  windows: Partial<Record<WindowSetGroup, ThumbnailState>>;
}

interface WorkspaceMapProps {
  spaces: readonly Workspace[];
  activeId: number;
  onSelect: (id: number) => void;
  onCreate: (name: string) => void;
}

export function WindowThumbnail({ group, state }: { group: WindowSetGroup; state?: ThumbnailState }) {
  const file = state?.documentName ?? groupDocuments[group][0];
  const content = documents[file];
  const terminalOpen = state?.terminalOpen ?? group !== "Review";
  return (
    <div
      aria-hidden="true"
      className={`window-thumbnail window-thumbnail--${group.toLowerCase()}`}
    >
      {(group === "Architecture" || file === "README.md") && (
        <>
          <div className="window-thumbnail__window window-thumbnail__window--document">
            <div className="window-thumbnail__bar">
              <span className="window-thumbnail__file-icon" />
              <b>{file}</b>
              <span className="window-thumbnail__controls">− □ ×</span>
            </div>
            <div className="window-thumbnail__document-body">
              <aside>
                {groupDocuments[group].map(name => name === file ? <strong key={name}>{name}</strong> : <span key={name}>{name}</span>)}
              </aside>
              <article>
                <span className="window-thumbnail__heading">{content.title}</span>
                <span className="window-thumbnail__summary">{content.summary}</span>
                {file === "architecture.md" && <div className="window-thumbnail__flow">
                  <span>Host</span><i>→</i><span>VM</span><i>→</i><span>Guest</span>
                </div>}
              </article>
            </div>
          </div>
        </>
      )}

      {file === "Makefile" && (
        <>
          <div className="window-thumbnail__window window-thumbnail__window--code">
            <div className="window-thumbnail__bar">
              <span className="window-thumbnail__file-icon" />
              <b>Makefile</b>
              <span className="window-thumbnail__controls">− □ ×</span>
            </div>
            <div className="window-thumbnail__code">
              <span><i>1</i><b>build:</b></span>
              <span><i>2</i> @bash ./scripts/image/build.sh</span>
              <span><i>3</i><b>run:</b></span>
              <span><i>4</i> @./scripts/vm/run.sh $(OSQ_RUN_ARGS)</span>
            </div>
          </div>
        </>
      )}

      {group === "Review" && (
        <>
          <div className="window-thumbnail__window window-thumbnail__window--review">
            <div className="window-thumbnail__bar">
              <span className="window-thumbnail__file-icon" />
              <b>{file}</b>
              <span className="window-thumbnail__controls">− □ ×</span>
            </div>
            <div className="window-thumbnail__review-copy">
              <strong className="window-thumbnail__heading">{content.title}</strong>
              <span>{content.summary}</span>
            </div>
          </div>
          <div className="window-thumbnail__window window-thumbnail__window--checks">
            <div className="window-thumbnail__bar">
              <span className="window-thumbnail__file-icon" />
              <b>{file === "testing.md" ? "compatibility.md" : "testing.md"}</b>
              <span className="window-thumbnail__controls">− □ ×</span>
            </div>
            <div className="window-thumbnail__file-rows">
              {(file === "testing.md" ? ["ARM64 native", "Linux ELF", "x86_64 CLI"] : ["Contracts", "VM boot", "Compatibility"]).map(label =>
                <span key={label}><i>•</i>{label}</span>
              )}
            </div>
          </div>
        </>
      )}
      {terminalOpen && (
        <div className={'window-thumbnail__window window-thumbnail__window--' + (group === "Build" ? "build" : "terminal")}>
          <div className="window-thumbnail__bar">
            <span className="window-thumbnail__term-icon">›_</span>
            <b>Preview terminal</b>
            <span className="window-thumbnail__controls">− □ ×</span>
          </div>
          <code><em>$</em> uname -m<br />aarch64<br /><em>$</em> <i /></code>
        </div>
      )}
    </div>
  );
}

export function WorkspaceMap({ spaces, activeId, onSelect, onCreate }: WorkspaceMapProps) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const activeSpace = spaces.find((space) => space.id === activeId) ?? spaces[0];
  const otherSpaces = spaces.filter((space) => space.id !== activeSpace?.id);

  function createWorkspace(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextName = name.trim();

    if (!nextName) {
      return;
    }

    onCreate(nextName);
    setName("");
    setCreating(false);
  }

  return (
    <section aria-labelledby="workspace-map-title" className="workspace-map">
      <h2 className="workspace-map__sr-only" id="workspace-map-title">
        Workspaces
      </h2>

      <div className="workspace-map__atlas">
        {activeSpace ? (
          <button
            aria-current="true"
            className="workspace-map__stage workspace-map__stage--active"
            onClick={() => onSelect(activeSpace.id)}
            type="button"
          >
            <span className="workspace-map__label">
              <span>{String(activeSpace.id).padStart(2, "0")}</span>
              {activeSpace.name}
            </span>
            <span className="workspace-map__desktop">
              <WindowThumbnail group={activeSpace.group} state={activeSpace.windows[activeSpace.group]} />
            </span>
          </button>
        ) : (
          <p className="workspace-map__empty">Create a workspace to begin.</p>
        )}

        {otherSpaces.length > 0 && (
          <div aria-label="Other workspaces" className="workspace-map__other">
            {otherSpaces.map((space) => (
              <button
                className="workspace-map__stage workspace-map__stage--compact"
                key={space.id}
                onClick={() => onSelect(space.id)}
                type="button"
              >
                <span className="workspace-map__label">
                  <span>{String(space.id).padStart(2, "0")}</span>
                  {space.name}
                </span>
                <span className="workspace-map__desktop">
                  <WindowThumbnail group={space.group} state={space.windows[space.group]} />
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      {creating ? (
        <form className="workspace-map__create-form" onSubmit={createWorkspace}>
          <label htmlFor="workspace-name">Workspace name</label>
          <input
            autoFocus
            id="workspace-name"
            maxLength={32}
            onChange={(event) => setName(event.target.value)}
            placeholder="Documentation"
            value={name}
          />
          <button disabled={!name.trim()} type="submit">
            Create
          </button>
          <button onClick={() => setCreating(false)} type="button">
            Cancel
          </button>
        </form>
      ) : (
        <button className="workspace-map__create" onClick={() => setCreating(true)} type="button">
          <span aria-hidden="true">+</span> New workspace
        </button>
      )}
    </section>
  );
}
