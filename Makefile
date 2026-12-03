SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help bootstrap preflight diagnose-host builder-package-lock builder-delete build run test clean contracts diagnose-contracts test-static test-codex test-codex-boundary test-codex-boundary-self \
	test-builder test-repo test-image test-vm test-compat test-negative test-performance test-rehearsal test-summary repo-build repo-key-init \
	test-ssh test-basics desktop mirror-package-lock ui-install ui-dev ui-build ui-test

help:
	@printf '%s\n' \
	  'OS-Q Milestone 1 entrypoints' \
	  '  make contracts          validate locks/schemas and materialize derived contracts' \
	  '  make diagnose-contracts run read-only WP0 diagnostics' \
	  '  make diagnose-host      write a read-only host capability report' \
	  '  make preflight          require all pinned G002 host inputs/capabilities' \
	  '  make bootstrap          provision/verify only the project-owned builder' \
	  '  make builder-package-lock regenerate the signed snapshot dependency closure' \
	  '  make mirror-package-lock regenerate the approved Debian mirror closure' \
	  '  make builder-delete     delete only the project-owned builder (OSQ_CONFIRM_DELETE=1)' \
	  '  make test-static        run G001 static and contract tests' \
	  '  make test-codex         run the G027 disposable-VM Codex boundary gate' \
	  '  make test-codex-boundary run the fail-closed G012 ARM64 boundary probe' \
	  '  make test-codex-boundary-self validate all 89 G012 dispatch and hostile evidence paths' \
	  '  make test-builder       run BS-001 through BS-006 fixture tests' \
	  '  make repo-key-init      create the ignored development-only signing key once' \
	  '  make repo-build         build the signed repository in the verified builder' \
	  '  make test-repo          run real isolated APT lifecycle and negative tests' \
	  '  make build              build the finalized ARM64 ext4 release image' \
	  '  make test-image         run G004 image and reproducibility verification' \
	  '  make run                run the native Apple Virtualization VM runner' \
	  '  make desktop            open the XFCE desktop window with a persistent /home' \
	  '  make test-vm            run G005 Swift, schema, and static VM checks' \
	  '  make test-ssh           run G006 real SSH, network, and cleanup checks' \
	  '  make test-compat        run G007 Linux compatibility in one disposable VM' \
	  '  make test-basics        verify persistent /home, clean boot log, and desktop login' \
	  '  make ui-install         install the pinned optional UI toolchain' \
	  '  make ui-dev             preview the web desktop and developer console' \
	  '  make ui-build           type-check and build the optional UI' \
	  '  make ui-test            verify FSD boundaries and build the optional UI' \
	  '  make test-negative      run NG-001 through NG-012 with actual/policy labels' \
	  '  make test-performance   run five measured boots and PF-001 through PF-005' \
	  '  make test-rehearsal     rebuild and exercise OS-Q from an isolated clean clone' \
	  '  make test               run the ordered final pipeline and write the canonical summary' \
	  '  make test-summary       validate the existing canonical summary and evidence hashes' \
	  '  make clean              remove generated out/ data' \
	  '  evidence                out/reports/test-summary.json and its hashed supporting files'

contracts:
	@./scripts/contracts/materialize-keyring-path.sh
	@./scripts/contracts/validate.py

diagnose-contracts:
	@./scripts/contracts/validate.py --diagnose

test-static:
	@./scripts/test/static.sh

test-codex:
	@bash ./scripts/test/codex.sh --boundary-only

test-codex-boundary:
	@bash ./scripts/test/codex-boundary.sh

test-codex-boundary-self:
	@bash ./scripts/test/codex-boundary.sh --self-test

diagnose-host:
	@./scripts/host/check.sh --diagnose

preflight:
	@./scripts/host/check.sh --require-ready

bootstrap:
	@./scripts/host/bootstrap.sh

builder-package-lock:
	@./scripts/builder/generate-package-lock.sh

mirror-package-lock:
	@OSQ_BUILDER_TOP_LEVEL=config/packages/mirror.top-level OSQ_BUILDER_PACKAGE_LOCK=config/packages/mirror.list \
	  ./scripts/builder/generate-package-lock.sh

builder-delete:
	@./scripts/builder/delete.sh

test-builder:
	@./scripts/test/builder.sh

repo-key-init:
	@bash ./scripts/repo/init-dev-key.sh

repo-build:
	@bash ./scripts/repo/build.sh

test-repo:
	@bash ./scripts/test/repo.sh

build:
	@bash ./scripts/image/build.sh

test-image:
	@bash ./scripts/test/image.sh

test:
	@python3 ./scripts/test/milestone-summary.py run

run:
	@./scripts/vm/run.sh $(OSQ_RUN_ARGS)

desktop:
	@./scripts/vm/run.sh --gui --state default $(if $(OSQ_PROJECT),--project-share $(OSQ_PROJECT)) $(OSQ_RUN_ARGS)

test-vm:
	@./scripts/test/vm.sh

test-ssh:
	@./scripts/test/ssh.sh

test-basics:
	@./scripts/test/basics.sh

test-compat:
	@./scripts/test/compatibility.sh

ui-install:
	@npm --prefix ui ci

ui-dev:
	@npm --prefix ui run dev

ui-build:
	@npm --prefix ui run build

ui-test:
	@npm --prefix ui test

clean:
	@./scripts/contracts/clean-output.sh

test-negative:
	@./scripts/test/negative.sh

test-performance:
	@./scripts/test/performance.sh

test-rehearsal:
	@./scripts/test/rehearsal.sh

test-summary:
	@./scripts/test/validate-summary.py out/reports/test-summary.json
