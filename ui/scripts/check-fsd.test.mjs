import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import * as fsdCheck from "./check-fsd.mjs";

const { collectViolations } = fsdCheck;

function fixture(files) {
  const root = mkdtempSync(path.join(tmpdir(), "osq-fsd-"));
  for (const [relativePath, source] of Object.entries(files)) {
    const destination = path.join(root, relativePath);
    mkdirSync(path.dirname(destination), { recursive: true });
    writeFileSync(destination, source);
  }
  return root;
}

test("accepts downward imports through slice public APIs", () => {
  const root = fixture({
    "pages/workspace/ui/Page.tsx": 'import { Panel } from "@/widgets/panel";',
    "widgets/panel/index.ts": 'export { Panel } from "./ui/Panel";',
    "widgets/panel/ui/Panel.tsx": 'import { Button } from "@/shared/ui";',
    "shared/ui/index.ts": 'export { Button } from "./Button";',
    "shared/ui/Button.tsx": "export const Button = 1;",
  });

  assert.deepEqual(collectViolations(root), []);
});

test("rejects upward imports", () => {
  const root = fixture({
    "entities/vm/ui/Card.tsx": 'import { Session } from "@/features/session";',
    "features/session/index.ts": "export const Session = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /upward import entities -> features/);
});

test("rejects same-layer cross-slice and deep cross-layer imports", () => {
  const root = fixture({
    "widgets/status/ui/Status.tsx": [
      'import { Panel } from "@/widgets/panel";',
      'import { Button } from "@/shared/ui/Button";',
    ].join("\n"),
    "widgets/panel/index.ts": "export const Panel = 1;",
    "shared/ui/Button.tsx": "export const Button = 1;",
  });
  const output = collectViolations(root).join("\n");

  assert.match(output, /cross-slice import in widgets/);
  assert.match(output, /deep import crosses a public API boundary/);
});

test("rejects relative imports that bypass layer or slice public APIs", () => {
  const root = fixture({
    "entities/vm/ui/Card.tsx": 'import { Session } from "../../../features/session";',
    "features/session/index.ts": "export const Session = 1;",
    "widgets/status/ui/Status.tsx": 'import { Panel } from "../../panel";',
    "widgets/panel/index.ts": "export const Panel = 1;",
  });
  const violations = collectViolations(root);

  assert.equal(violations.length, 2);
  assert.match(violations.join("\n"), /relative import crosses an FSD boundary/);
});

test("rejects source files outside the exact FSD roots", () => {
  const root = fixture({
    "lib/session.ts": 'import { WorkspacePage } from "@/pages/workspace";',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /outside the allowed FSD roots/);
});

test("applies FSD direction rules to static dynamic imports", () => {
  const root = fixture({
    "entities/vm/ui/Card.tsx": 'const page = import("@/pages/workspace");',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /upward import entities -> pages/);
});

test("allows only the app public API from the composition root", () => {
  const accepted = fixture({
    "main.tsx": 'import { App } from "@/app";',
    "app/index.ts": "export const App = 1;",
  });
  assert.deepEqual(collectViolations(accepted), []);

  const rejected = fixture({
    "main.tsx": 'import { WorkspacePage } from "@/pages/workspace";',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });
  assert.match(collectViolations(rejected).join("\n"), /composition root may import only @\/app/);
});

test("rejects no-whitespace static imports that cross upward", () => {
  const root = fixture({
    "entities/vm/ui/Card.tsx": 'import{WorkspacePage}from "@/pages/workspace";',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /upward import entities -> pages/);
});

test("rejects commented and no-substitution dynamic imports that cross upward", () => {
  const root = fixture({
    "entities/vm/ui/Card.tsx": [
      'const page = import(/* chunk */ "@/pages/workspace");',
      "const otherPage = import(`@/pages/workspace`);",
    ].join("\n"),
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  const output = collectViolations(root).join("\n");
  assert.equal((output.match(/upward import entities -> pages/g) ?? []).length, 2);
});

test("rejects import type dependencies that cross upward", () => {
  const root = fixture({
    "entities/vm/model/types.ts": 'export type Page = import("@/pages/workspace").WorkspacePage;',
    "pages/workspace/index.ts": "export type WorkspacePage = {};",
  });

  assert.match(collectViolations(root).join("\n"), /upward import entities -> pages/);
});

test("rejects alias traversal before classifying the target layer", () => {
  const root = fixture({
    "app/ui/App.tsx": [
      'import { WorkspacePage } from "@/app/../pages/workspace/ui/WorkspacePage";',
      "export const App = WorkspacePage;",
    ].join("\n"),
    "pages/workspace/ui/WorkspacePage.tsx": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /alias import traversal/);
});

test("rejects JavaScript-family source files under src", () => {
  const root = fixture({
    "entities/vm/leak.js": 'import { WorkspacePage } from "@/pages/workspace";',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /JavaScript-family source is forbidden/);
});

test("applies FSD direction rules to TypeScript module extensions", () => {
  const root = fixture({
    "entities/vm/model/leak.mts": 'import { WorkspacePage } from "@/pages/workspace";',
    "pages/workspace/index.ts": "export const WorkspacePage = 1;",
  });

  assert.match(collectViolations(root).join("\n"), /upward import entities -> pages/);
});

test("ignores import-like text in comments and template literals", () => {
  const root = fixture({
    "entities/vm/model/note.ts": [
      '// import { WorkspacePage } from "@/pages/workspace";',
      'export const note = `import { WorkspacePage } from "@/pages/workspace";`;',
    ].join("\n"),
  });

  assert.deepEqual(collectViolations(root), []);
});

test("requires exactly one index module entry pointing to main.tsx", () => {
  const accepted = fixture({
    "index.html": [
      '<script type="module" src="/src/main.tsx"></script>',
      '<!-- <script type="module" src="/src/pages/workspace/index.ts"></script> -->',
    ].join("\n"),
  });
  assert.deepEqual(fsdCheck.collectIndexViolations(path.join(accepted, "index.html")), []);

  const extraEntry = fixture({
    "index.html": [
      '<script type="module" src="/src/main.tsx"></script>',
      '<script src="/src/entities/vm/leak.js" type="module"></script>',
    ].join("\n"),
  });
  assert.match(
    fsdCheck.collectIndexViolations(path.join(extraEntry, "index.html")).join("\n"),
    /exactly one module entry \/src\/main\.tsx/,
  );

  const wrongEntry = fixture({
    "index.html": '<script type="module" src="/src/app/index.ts"></script>',
  });
  assert.match(
    fsdCheck.collectIndexViolations(path.join(wrongEntry, "index.html")).join("\n"),
    /exactly one module entry \/src\/main\.tsx/,
  );
});
