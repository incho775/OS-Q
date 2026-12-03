import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "@/app";

const root = document.getElementById("root");

if (!root) {
  throw new Error("OS-Q UI root element was not found");
}

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

