import { useState } from "react";

import { Icon } from "./Icon";

import "./project-drawer.css";

type Place = "Project" | "Documents" | "Tools";

type ProjectDrawerProps = {
  onOpenFile: (name: string) => void;
  onOpenTerminal: () => void;
  onConsole: () => void;
};

const placeDetails: Record<Place, { icon: "folder" | "book" | "settings"; path: string }> = {
  Project: { icon: "folder", path: "/run/osq/project" },
  Documents: { icon: "book", path: "/run/osq/project/docs" },
  Tools: { icon: "settings", path: "Developer tools" },
};

export function ProjectDrawer({ onOpenFile, onOpenTerminal, onConsole }: ProjectDrawerProps) {
  const [place, setPlace] = useState<Place>("Project");

  return (
    <section className="project-drawer" aria-label="Project desktop">
      <nav className="project-drawer__places" aria-label="Desktop locations">
        {(Object.keys(placeDetails) as Place[]).map((name) => (
          <button
            aria-pressed={place === name}
            className="project-drawer__place"
            data-active={place === name}
            key={name}
            onClick={() => setPlace(name)}
            type="button"
          >
            <span className="project-drawer__place-icon" aria-hidden="true">
              <Icon name={placeDetails[name].icon} />
            </span>
            <span>{name}</span>
          </button>
        ))}
      </nav>

      <div className="project-drawer__sheet">
        <header className="project-drawer__heading">
          <span className="project-drawer__heading-icon" aria-hidden="true">
            <Icon name={placeDetails[place].icon} />
          </span>
          <strong>{place}</strong>
          <span>{placeDetails[place].path}</span>
        </header>

        <div className="project-drawer__items">
          {place === "Project" && (
            <>
              <DrawerItem icon="folder" label="docs" onClick={() => setPlace("Documents")} />
              <DrawerItem icon="settings" label="Tools" onClick={() => setPlace("Tools")} />
              <DrawerItem icon="file" label="README.md" onClick={() => onOpenFile("README.md")} />
              <DrawerItem icon="code" label="Makefile" onClick={() => onOpenFile("Makefile")} />
            </>
          )}
          {place === "Documents" && (
            <>
              <DrawerItem icon="layers" label="architecture.md" onClick={() => onOpenFile("architecture.md")} />
              <DrawerItem icon="check" label="testing.md" onClick={() => onOpenFile("testing.md")} />
              <DrawerItem icon="globe" label="compatibility.md" onClick={() => onOpenFile("compatibility.md")} />
            </>
          )}
          {place === "Tools" && (
            <>
              <DrawerItem icon="terminal" label="Terminal" onClick={onOpenTerminal} />
              <DrawerItem icon="monitor" label="Developer Console" onClick={onConsole} />
              <DrawerItem icon="code" label="Makefile" onClick={() => onOpenFile("Makefile")} />
              <DrawerItem icon="check" label="Test guide" onClick={() => onOpenFile("testing.md")} />
            </>
          )}
        </div>

        <footer className="project-drawer__actions">
          <button
            type="button"
            onClick={() => place === "Project" ? onOpenFile("README.md") : setPlace("Project")}
          >
            <Icon name={place === "Project" ? "file" : "back"} />
            {place === "Project" ? "Open README" : "Back to project"}
          </button>
          <button type="button" onClick={onOpenTerminal}>
            <Icon name="terminal" />
            Open in Terminal
          </button>
          <button type="button" onClick={onConsole}>
            <Icon name="activity" />
            Machine status
          </button>
        </footer>
      </div>
    </section>
  );
}

type DrawerItemProps = {
  icon: "folder" | "file" | "code" | "layers" | "check" | "globe" | "terminal" | "monitor" | "settings";
  label: string;
  onClick: () => void;
};

function DrawerItem({ icon, label, onClick }: DrawerItemProps) {
  return (
    <button className="project-drawer__item" onClick={onClick} type="button">
      <span className="project-drawer__item-art" data-icon={icon} aria-hidden="true">
        <Icon name={icon} />
      </span>
      <span>{label}</span>
    </button>
  );
}
