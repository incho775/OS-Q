import { lstatSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import * as ts from "typescript/unstable/ast";
import { API as TypeScriptAPI } from "typescript/unstable/sync";

const layerRank = new Map([
  ["shared", 0],
  ["entities", 1],
  ["features", 2],
  ["widgets", 3],
  ["pages", 4],
  ["app", 5],
]);

const compositionRoot = "main.tsx";
const sourceExtensions = new Set([".ts", ".tsx", ".mts", ".cts"]);
const forbiddenJavaScriptExtensions = new Set([".js", ".jsx", ".mjs", ".cjs"]);

function sourceTree(directory, srcRoot) {
  const files = [];
  const violations = [];

  for (const entry of readdirSync(directory).sort()) {
    const candidate = path.join(directory, entry);
    const stats = lstatSync(candidate);
    const relative = path.relative(srcRoot, candidate);

    if (stats.isSymbolicLink()) {
      violations.push(`${relative}: symbolic links are forbidden under src`);
      continue;
    }

    if (stats.isDirectory()) {
      const nested = sourceTree(candidate, srcRoot);
      files.push(...nested.files);
      violations.push(...nested.violations);
      continue;
    }

    if (!stats.isFile()) {
      violations.push(`${relative}: non-regular files are forbidden under src`);
      continue;
    }

    const extension = path.extname(candidate);
    if (forbiddenJavaScriptExtensions.has(extension)) {
      violations.push(`${relative}: JavaScript-family source is forbidden; use TypeScript`);
    } else if (sourceExtensions.has(extension)) {
      files.push(candidate);
    }
  }

  return { files, violations };
}

function locationFor(file, srcRoot) {
  const relative = path.relative(srcRoot, file);
  const parts = relative.split(path.sep);
  const layer = layerRank.has(parts[0]) ? parts[0] : null;
  const slice = parts[1] ?? null;
  return { layer, slice, depth: parts.length, compositionRoot: relative === compositionRoot };
}

function isInside(root, candidate) {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  return relative === "" || (!path.isAbsolute(relative) && relative !== ".." && !relative.startsWith(`..${path.sep}`));
}

function modulePath(specifier) {
  return specifier.split(/[?#]/, 1)[0];
}

function aliasTargetFor(specifier, srcRoot) {
  const pathname = modulePath(specifier);
  const parts = pathname.slice(2).split("/");
  if (parts.some((part) => part === "" || part === "." || part === "..")) {
    return { error: `alias import traversal is forbidden: ${specifier}` };
  }

  const resolved = path.resolve(srcRoot, ...parts);
  if (!isInside(srcRoot, resolved)) {
    return { error: `alias import escapes src: ${specifier}` };
  }

  return { ...locationFor(resolved, srcRoot), depth: parts.length };
}

function isPublicImport(target) {
  if (target.layer === "shared") {
    return target.depth === 2;
  }

  if (target.layer === "app") {
    return target.depth === 1;
  }

  return target.depth === 2;
}

function staticModuleSpecifier(node) {
  return ts.isStringLiteralLikeNode(node) ? node.text : null;
}

function dependencySpecifiers(program, file) {
  const sourceFile = program.getSourceFile(file);
  if (!sourceFile) {
    return {
      dependencies: [],
      violations: ["TypeScript parser did not return a source file"],
    };
  }

  const dependencies = [];
  const violations = program
    .getSyntacticDiagnostics(file)
    .map(
      (diagnostic) =>
        `TypeScript parse failure at offset ${diagnostic.pos}: ${diagnostic.text}`,
    );

  function add(node, expression) {
    const specifier = staticModuleSpecifier(expression);
    if (specifier !== null) {
      dependencies.push({ index: node.getStart(sourceFile), specifier });
    }
  }

  function visit(node) {
    if (ts.isImportDeclaration(node) && node.moduleSpecifier) {
      add(node, node.moduleSpecifier);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier) {
      add(node, node.moduleSpecifier);
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      node.moduleReference.expression
    ) {
      add(node, node.moduleReference.expression);
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument)
    ) {
      add(node, node.argument.literal);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      if (node.arguments.length !== 1 || staticModuleSpecifier(node.arguments[0]) === null) {
        violations.push(`dynamic import must use one static string literal at offset ${node.getStart(sourceFile)}`);
      } else {
        add(node, node.arguments[0]);
      }
    }

    node.forEachChild(visit);
  }

  visit(sourceFile);
  dependencies.sort((left, right) => left.index - right.index);
  return { dependencies, violations };
}

export function collectViolations(srcRoot) {
  const absoluteRoot = path.resolve(srcRoot);
  const scanned = sourceTree(absoluteRoot, absoluteRoot);
  const violations = [...scanned.violations];

  if (scanned.files.length === 0) {
    return violations;
  }

  const api = new TypeScriptAPI({ cwd: path.dirname(absoluteRoot) });
  let snapshot;

  try {
    snapshot = api.updateSnapshot({ openFiles: scanned.files });

    for (const file of scanned.files) {
      const relativeFile = path.relative(absoluteRoot, file);
      const importer = locationFor(file, absoluteRoot);

      if (!importer.layer && !importer.compositionRoot) {
        violations.push(`${relativeFile}: source file is outside the allowed FSD roots`);
        continue;
      }

      const project = snapshot.getDefaultProjectForFile(file);
      if (!project) {
        violations.push(`${relativeFile}: TypeScript parser did not assign a project`);
        continue;
      }

      const parsed = dependencySpecifiers(project.program, file);
      violations.push(...parsed.violations.map((violation) => `${relativeFile}: ${violation}`));

      for (const dependency of parsed.dependencies) {
        const { specifier } = dependency;

        if (specifier.startsWith(".")) {
          const resolved = path.resolve(path.dirname(file), modulePath(specifier));
          if (!isInside(absoluteRoot, resolved)) {
            violations.push(`${relativeFile}: relative import escapes src: ${specifier}`);
            continue;
          }

          const target = locationFor(resolved, absoluteRoot);
          if (!target.layer) {
            violations.push(`${relativeFile}: relative import targets outside the allowed FSD roots: ${specifier}`);
            continue;
          }
          if (importer.compositionRoot) {
            violations.push(`${relativeFile}: composition root may import only @/app: ${specifier}`);
            continue;
          }
          const crossesLayer = importer.layer && target.layer && importer.layer !== target.layer;
          const crossesSlice =
            importer.layer &&
            target.layer === importer.layer &&
            importer.layer !== "app" &&
            importer.slice !== target.slice;

          if (crossesLayer || crossesSlice) {
            violations.push(`${relativeFile}: relative import crosses an FSD boundary: ${specifier}`);
          }
          continue;
        }

        if (specifier.startsWith("/")) {
          violations.push(`${relativeFile}: absolute source import is forbidden: ${specifier}`);
          continue;
        }

        if (!specifier.startsWith("@/")) {
          continue;
        }

        const target = aliasTargetFor(specifier, absoluteRoot);
        if (target.error) {
          violations.push(`${relativeFile}: ${target.error}`);
          continue;
        }
        if (!target.layer) {
          violations.push(`${relativeFile}: import targets outside the allowed FSD roots: ${specifier}`);
          continue;
        }

        if (importer.compositionRoot) {
          if (target.layer !== "app" || !isPublicImport(target)) {
            violations.push(`${relativeFile}: composition root may import only @/app: ${specifier}`);
          }
          continue;
        }

        if (layerRank.get(target.layer) > layerRank.get(importer.layer)) {
          violations.push(`${relativeFile}: upward import ${importer.layer} -> ${target.layer}: ${specifier}`);
          continue;
        }

        if (
          target.layer === importer.layer &&
          target.slice !== importer.slice &&
          importer.layer !== "app"
        ) {
          violations.push(`${relativeFile}: cross-slice import in ${importer.layer}: ${specifier}`);
          continue;
        }

        if (target.layer !== importer.layer && !isPublicImport(target)) {
          violations.push(`${relativeFile}: deep import crosses a public API boundary: ${specifier}`);
        }
      }
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    violations.push(`TypeScript parser failed closed: ${message}`);
  } finally {
    snapshot?.dispose();
    api.close();
  }

  return violations;
}

function scriptAttributes(source) {
  const attributes = new Map();
  const pattern = /\b(type|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/gi;
  for (const match of source.matchAll(pattern)) {
    attributes.set(match[1].toLowerCase(), match[2] ?? match[3] ?? match[4]);
  }
  return attributes;
}

export function collectIndexViolations(indexHtml) {
  let source;
  try {
    source = readFileSync(indexHtml, "utf8");
  } catch {
    return ["index.html: required UI entry document is missing or unreadable"];
  }

  const withoutComments = source.replace(/<!--[\s\S]*?-->/g, "");
  const moduleEntries = [];
  for (const match of withoutComments.matchAll(/<script\b([^>]*)>/gi)) {
    const attributes = scriptAttributes(match[1]);
    if ((attributes.get("type") ?? "").toLowerCase() === "module") {
      moduleEntries.push(attributes.get("src") ?? null);
    }
  }

  return moduleEntries.length === 1 && moduleEntries[0] === "/src/main.tsx"
    ? []
    : [
        `index.html: expected exactly one module entry /src/main.tsx, got ${JSON.stringify(moduleEntries)}`,
      ];
}

export function checkFsd(srcRoot, indexHtml = null) {
  const violations = [
    ...collectViolations(srcRoot),
    ...(indexHtml === null ? [] : collectIndexViolations(indexHtml)),
  ];
  if (violations.length > 0) {
    throw new Error(`FSD boundary check failed:\n${violations.map((item) => `- ${item}`).join("\n")}`);
  }
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
  const currentFile = fileURLToPath(import.meta.url);
  const uiRoot = path.resolve(path.dirname(currentFile), "..");
  checkFsd(path.join(uiRoot, "src"), path.join(uiRoot, "index.html"));
  console.log("FSD boundary check passed");
}
