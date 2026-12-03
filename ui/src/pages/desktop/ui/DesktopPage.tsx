import { useEffect, useRef, useState } from "react";
import { Icon } from "./Icon";
import { ProjectDrawer } from "./ProjectDrawer";
import { documents, groupDocuments, WindowSet, type WindowSetGroup as Group } from "./WindowSet";
import { WindowThumbnail, WorkspaceMap } from "./WorkspaceMap";
import "./desktop.css";

type Scene = "windows" | "project" | "map";
type WindowState = { documentName: string; terminalOpen: boolean };
type Space = {
  id: number;
  name: string;
  group: Group;
  windows: Partial<Record<Group, WindowState>>;
};
const groups: readonly Group[] = ["Architecture", "Build", "Review"];

function newWindow(group: Group): WindowState {
  return { documentName: groupDocuments[group][0], terminalOpen: group !== "Review" };
}

function newSpace(id: number, name: string, group: Group): Space {
  return { id, name, group, windows: { [group]: newWindow(group) } };
}

function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 15000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <time dateTime={now.toISOString()} title={now.toLocaleDateString()}>
      {now.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}
    </time>
  );
}

export function DesktopPage() {
  const [spaces, setSpaces] = useState<Space[]>(() => [
    newSpace(1, "Development", "Architecture"), newSpace(2, "Build", "Build"), newSpace(3, "Reading", "Review"),
  ]);
  const [activeId, setActiveId] = useState(1);
  const [scene, setScene] = useState<Scene>("windows");
  const active = spaces.find(space => space.id === activeId)!;
  const content = useRef<HTMLElement>(null);

  function openScene(next: Scene, focusTerminal = false) {
    setScene(next);
    requestAnimationFrame(() => {
      const input = focusTerminal && content.current?.querySelector<HTMLInputElement>(".desktop-active-set:not([hidden]) input");
      (input || content.current)?.focus({ preventScroll: true });
    });
  }

  function updateWindow(group: Group, patch: Partial<WindowState> = {}) {
    setSpaces(previous => previous.map(space => space.id === activeId ? {
      ...space, group,
      windows: {...space.windows, [group]: {...(space.windows[group] ?? newWindow(group)), ...patch}},
    } : space));
  }

  function openSpace(id: number) {
    setActiveId(id);
    openScene("windows");
  }

  function createSpace(name: string) {
    const id = Math.max(...spaces.map(space => space.id)) + 1;
    setSpaces(previous => [...previous, newSpace(id, name, "Architecture")]);
    openSpace(id);
  }

  function showTerminal() {
    updateWindow(active.group, {terminalOpen: true});
    openScene("windows", true);
  }

  function openFile(name: string) {
    updateWindow(documents[name].group, { documentName: name });
    openScene("windows");
  }

  return (
    <div className="desktop" lang="en">
      <header className="desktop-bar">
        <nav className="desktop-launchers" aria-label="Desktop tools">
          <button className="desktop-brand" type="button" title="Window sets" aria-label="Window sets" onClick={() => openScene("windows")}>OS-Q</button>
          <button type="button" aria-label="Project drawer" title="Project drawer" aria-pressed={scene === "project"} onClick={() => openScene(scene === "project" ? "windows" : "project")}><Icon name="folder"/></button>
          <button type="button" aria-label="Open terminal" title="Open terminal" onClick={showTerminal}><Icon name="terminal"/></button>
          <button type="button" aria-label="Workspace map" title="Workspace map" aria-pressed={scene === "map"} onClick={() => openScene(scene === "map" ? "windows" : "map")}><Icon name="layout"/></button>
        </nav>
        <nav className="desktop-switcher" aria-label="Switch workspace">
          {spaces.filter(space => space.id <= 3 || space.id === activeId).map(space =>
            <button type="button" key={space.id} title={space.name} aria-label={'Workspace ' + space.id + ': ' + space.name} aria-pressed={space.id === activeId} onClick={() => openSpace(space.id)}>{space.id}</button>
          )}
        </nav>
        <div className="desktop-status">
          <a href="#console" title="Developer console" aria-label="Developer console"><Icon name="activity" size={17}/><span>Developer console</span></a>
          <Clock/>
        </div>
      </header>
      <main className="desktop-scene" ref={content} tabIndex={-1} aria-label={scene === "map" ? "Workspace map" : scene === "project" ? "Project drawer" : active.name + " workspace"}>
        <div className="desktop-stage" hidden={scene !== "windows"}>
          <nav className="desktop-sets" aria-label="Switch window set">
            {groups.filter(group => group !== active.group).map(group =>
              <button type="button" className="desktop-parked" key={group} onClick={() => { updateWindow(group); openScene("windows"); }} aria-label={'Switch to ' + group + ' window set'}>
                <span className="desktop-parked-image"><WindowThumbnail group={group} state={active.windows[group]}/></span>
                <span className="desktop-parked-label">{group}</span>
              </button>
            )}
          </nav>
          {spaces.flatMap(space => groups.map(group => {
            const state = space.windows[group];
            return state && <div className="desktop-active-set" key={space.id + group} hidden={space.id !== activeId || group !== active.group}>
              <WindowSet group={group} {...state} onDocumentChange={name => updateWindow(group, {documentName: name})}
                onTerminalChange={open => updateWindow(group, {terminalOpen: open})} onOpenProject={() => openScene("project")}/>
            </div>;
          }))}
        </div>
        {scene === "project" && <ProjectDrawer onOpenFile={openFile} onOpenTerminal={showTerminal} onConsole={() => { window.location.hash = "console"; }}/>}
        {scene === "map" && <WorkspaceMap spaces={spaces} activeId={activeId} onSelect={openSpace} onCreate={createSpace}/>}
      </main>
    </div>
  );
}
