# Design

## Source of truth

- Status: Active
- Last refreshed: 2026-11-21
- Primary product surfaces: OS-Q XFCE desktop, browser desktop preview, and developer console on macOS
- Evidence reviewed: `.omx/specs/deep-interview-lightweight-developer-os.md`, `.omx/plans/prd-os-q-milestone-1.md`, `README.md`, `docs/architecture.md`, `vm-runner/README.md`

## Brand

- Personality: precise, calm, inspectable, and built for people who want to understand their machine.
- Trust signals: real architecture and compatibility labels, explicit connection state, visible resource budgets, and commands that can be copied without translation.
- Avoid: consumer-OS gloss, fake telemetry, neon-on-black hacker styling, ornamental charts, and claims that every Linux binary is compatible.

## Product goals

- Goals: make boot state, resource use, project sharing, and Linux application compatibility understandable at a glance; establish a durable FSD frontend boundary before guest integration.
- Non-goals: replace the serial console, hide low-level diagnostics, or imply DMG/EXE compatibility.
- Success signals: the UI runs locally, is keyboard usable, clearly labels preview data, and passes automated FSD boundary, type, and production-build checks.

## Personas and jobs

- Primary personas: an OS-Q developer building on Apple Silicon macOS; a Linux developer evaluating whether a tool will run in the ARM64 guest.
- User jobs: see whether the machine is ready, understand where time and memory went, copy the next command, and distinguish native, translated, and unsupported applications.
- Key contexts of use: inside the OS-Q XFCE session and beside a terminal during image development.

## Information architecture

- The web desktop opens at `/`. Its single top panel provides access to window sets, the project drawer, the preview terminal, and the workspace map.
- The developer console at `/#console` shows machine state, boot trace, compatibility, and shared-project context.

## Web desktop

The [window sets concept](docs/design-concepts/05-desktop-interactions/window-sets.png) supplies the shared palette. Use the [desktop color tokens](ui/src/app/styles/desktop-tokens.css) for all three views. The top panel is navy, documents use a paper surface, and terminals use charcoal. Pale cyan outlines the focused group, pale teal marks the selected document, and amber marks the current workspace and command prompt.

Window sets keep a document and its terminal together. The project drawer opens files in the appropriate set. The map switches between workspaces and creates new ones. The active document and terminal visibility belong to each set in each workspace for the lifetime of the page. The desktop uses the English labels from the concept studies, while the developer console uses Korean.

## Design principles

- Evidence before decoration: every prominent visual answers a development question.
- Progressive capability: the graphical session stays minimal while the serial console remains available.
- Honest boundaries: native ARM64, optional translated x86_64, and unsupported cases use different language and states.
- Tradeoffs: information density is preferred over marketing whitespace, but no panel may require horizontal scrolling at 1024 px.

## Developer console visual language

- Color: `Steel Paper #E8EEF0`, `Carbon Ink #172126`, `River #1E6575`, `Signal Clay #C85E45`, `Mist Line #C8D4D8`, and `Moss #607A70`.
- Typography: `Avenir Next`/`Inter`/system sans for interface copy; `SFMono-Regular`/`Liberation Mono`/monospace for metrics and commands.
- Spacing/layout rhythm: 4 px base unit; 8/12/16/24/32 px working scale; an asymmetric 22rem status rail plus flexible workbench.
- Shape/radius/elevation: 2 px to 14 px radii describe function; thin borders and inset surfaces replace floating card shadows.
- Motion: one boot-trace reveal and restrained state transitions; all motion is removed under `prefers-reduced-motion`.
- Imagery/iconography: text, status marks, and system symbols only. The signature element is the vertical boot trace rail, which turns the machine lifecycle into navigation-quality information.

## Components

- Existing components to reuse: none; this is the first OS-Q UI surface.
- New/changed components: shell header, machine status card, boot trace, session controls, compatibility list, command block, and project-share panel.
- Variants and states: connected/preview/offline machine state; ready/waiting boot stages; native/translated/unsupported compatibility.
- Token/component ownership: global tokens live in `ui/src/app/styles`; reusable primitives live in `ui/src/shared/ui`; domain presentation remains in the owning entity slice.

## Accessibility

- Target standard: WCAG 2.2 AA for the web preview.
- Keyboard/focus behavior: every action is a native button or link; focus is always visible; the boot trace is an ordered list.
- Contrast/readability: status never relies on color alone; code uses a minimum 14 px size; body text targets at least 4.5:1 contrast.
- Screen-reader semantics: one `main`, meaningful section headings, live machine-state announcement, and explicit button labels.
- Reduced motion and sensory considerations: animations are disabled when reduced motion is requested; no flashing or continuous ambient animation.

## Responsive behavior

- Supported breakpoints/devices: desktop-first from 1024 px; compact single-column layout below 900 px; readable minimum width 360 px.
- Layout adaptations: status rail becomes the first content block; workbench panels stack; command rows wrap safely.
- Touch/hover differences: hover is supplementary; 44 px minimum interactive height is retained on compact layouts.

## Interaction states

- Loading: boot trace uses waiting labels instead of skeleton decoration.
- Empty: a disconnected machine explains the exact `make run` command.
- Error: show the failed stage and preserve the diagnostic command.
- Success: announce ready state and expose the project-share path.
- Disabled: unavailable actions state the missing runtime integration in adjacent copy.
- Offline/slow network: the base UI remains useful because compatibility and command guidance are local.

## Content voice

- Tone: Korean-first, direct, technical without unexplained acronyms.
- Terminology: use “머신”, “부팅”, “공유 폴더”, and explicit architecture labels; use “호환” only with a stated ABI/architecture scope.
- Microcopy rules: actions use verbs, states describe facts, and preview values are always marked `PREVIEW`.

## Implementation constraints

- Framework/styling system: React 19, TypeScript, Vite, and plain CSS; no component or CSS framework.
- The developer console uses `ui/src/app/styles/index.css`. The web desktop palette is scoped to `.desktop` in `ui/src/app/styles/desktop-tokens.css`.
- Performance constraints: no runtime data-visualization dependency; initial production JavaScript should remain below 200 KiB gzip.
- Compatibility constraints: the UI is isolated from the Debian headless image until a later GUI-profile goal explicitly integrates it.
- Test/screenshot expectations: `npm test` must prove FSD boundaries, TypeScript correctness, and a production build; visual smoke inspection is required when a browser runner is available.

## Open questions

- [ ] Choose the guest GUI runtime and compositor before integrating `ui/dist` into an image profile; owner: OS-Q architecture; impact: image size and memory budget.
- [ ] Replace preview data with a versioned VM-status adapter after the runner exposes a stable control/status channel; owner: VM runner; impact: live controls.
