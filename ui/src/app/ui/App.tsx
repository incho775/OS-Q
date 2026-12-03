import { useEffect, useState } from "react";
import { DesktopPage } from "@/pages/desktop";
import { WorkspacePage } from "@/pages/workspace";

import "../styles/index.css";
import "../styles/desktop-tokens.css";

export function App() {
  const [consoleOpen, setConsoleOpen] = useState(() => window.location.hash === "#console");
  useEffect(() => {
    function navigate() { setConsoleOpen(window.location.hash === "#console"); }
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, []);
  useEffect(() => {
    document.title = consoleOpen ? "OS-Q Developer Console" : "OS-Q Desktop";
    document.documentElement.lang = consoleOpen ? "ko" : "en";
  }, [consoleOpen]);
  return <>
    <div hidden={consoleOpen}><DesktopPage /></div>
    {consoleOpen && <><a className="desktop-return" href="#">← OS-Q Desktop</a><WorkspacePage /></>}
  </>;
}
