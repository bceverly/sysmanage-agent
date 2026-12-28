# SysManage Agent Makefile
# Provides testing and linting for Python agent

.PHONY: lint-license-headers lint-license-headers-fix lint-test-constraints test-lucky13 release force-release test lint clean setup install-dev install-dev-rpm help format-python start start-privileged start-unprivileged stop security security-full security-python security-secrets security-upgrades sonarqube-scan install-sonar-scanner installer installer-deb installer-alpine installer-rpm installer-msi installer-msi-x64 installer-msi-arm64 installer-msi-all installer-openbsd installer-freebsd installer-netbsd snap snap-clean snap-install snap-uninstall snap-strict snap-strict-clean snap-strict-install snap-strict-uninstall sbom deploy-check-deps checksums release-notes deploy-launchpad deploy-obs deploy-copr deploy-snap deploy-docs-repo release-local translate translate-dry translate-check

# Default target
help:
	@echo "SysManage Agent - Available targets:"
	@echo "  make start             - Start SysManage Agent (unprivileged for security)"
	@echo "  make start-privileged  - Start SysManage Agent with elevated privileges"
	@echo "  make start-unprivileged - Start SysManage Agent without elevated privileges"
	@echo "  make stop              - Stop SysManage Agent (auto-detects shell/platform)"
	@echo ""
	@echo "Development targets:"
	@echo "  make test          - Run all unit tests"
	@echo "  make test-lucky13  - MITRE Lucky 13 unforgivable-vulnerability checks (also in make security)"
	@echo "  make test-security-regression - every fixed security finding's test (tests/security_regression)"
	@echo "  make fuzz          - Deep fuzz run of the message dispatcher and validators (tests/fuzz)"
	@echo "  make lint          - Run Python linting"
	@echo "  make lint-license-headers - Copyright + license header on every source file"
	@echo "  make lint-license-headers-fix - Add missing headers / bump a stale year"
	@echo "  make format-python - Format Python code"
	@echo "  make setup         - Install development dependencies"
	@echo "  make clean         - Clean test artifacts and cache"
	@echo "  make install-dev   - Install development tools (includes packaging tools on Ubuntu)"
	@echo "  make check-test-models - Check model synchronization and database compatibility"
	@echo "  make security      - Run comprehensive security analysis (all tools)"
	@echo "  make security-full - Run comprehensive security analysis (all tools)"
	@echo "  make lint-supply-chain - Hidden characters, opaque content, workflows, backdoor rules"
	@echo "  make lint-workflows    - zizmor + actionlint over .github/ (pinned, verified tools)"
	@echo "  make analyze-supply-chain - OSV-Scanner, deptry, vulture (advisory counts), mypy ratchet"
	@echo "  make types-baseline   - Rewrite mypy-baseline.txt after fixing type errors"
	@echo "  make security-python - Run Python security scanning (Bandit + Safety)"
	@echo "  make security-secrets - Run secrets detection"
	@echo "  make security-upgrades - Check for security package upgrades"
	@echo "  make sonarqube-scan - Run SonarQube/SonarCloud analysis"
	@echo "  make install-sonar-scanner - Install SonarQube scanner locally"
	@echo ""
	@echo "Packaging targets:"
	@echo "  make installer     - Build installer package (auto-detects platform)"
	@echo "  make installer-deb - Build Ubuntu/Debian .deb package (explicit)"
	@echo "  make installer-alpine - Build Alpine .apk packages via Docker (explicit)"
	@echo "  make installer-rpm - Build CentOS/RHEL/Fedora .rpm package (explicit)"
	@echo "  make installer-msi - Build Windows .msi package for x64 (default)"
	@echo "  make installer-msi-x64 - Build Windows .msi package for x64"
	@echo "  make installer-msi-arm64 - Build Windows .msi package for ARM64"
	@echo "  make installer-msi-all - Build Windows .msi for both x64 and ARM64"
	@echo "  make installer-openbsd - Prepare OpenBSD port (copy to /usr/ports)"
	@echo "  make installer-freebsd - Build FreeBSD .pkg package"
	@echo "  make installer-netbsd - Build NetBSD .tgz package"
	@echo "  make snap          - Build Ubuntu Snap package (classic confinement)"
	@echo "  make snap-clean    - Clean snap build artifacts"
	@echo "  make snap-install  - Install locally built snap package (Ubuntu only)"
	@echo "  make snap-uninstall - Uninstall snap package (Ubuntu only)"
	@echo "  make snap-strict   - Build Ubuntu Snap package (strict confinement)"
	@echo "  make snap-strict-clean - Clean strict snap build artifacts"
	@echo "  make snap-strict-install - Install locally built strict snap (Ubuntu only)"
	@echo "  make snap-strict-uninstall - Uninstall strict snap (Ubuntu only)"
	@echo "  make sbom          - Generate Software Bill of Materials (CycloneDX format)"
	@echo ""
	@echo "Deploy targets (local build & publish):"
	@echo "  make deploy-check-deps - Verify deployment tools are installed"
	@echo "  make checksums         - Generate SHA256 checksums for packages in installer/dist/"
	@echo "  make release-notes     - Generate release notes markdown"
	@echo "  make deploy-launchpad  - Build & upload source packages to Launchpad PPA"
	@echo "  make deploy-obs        - Upload to openSUSE Build Service"
	@echo "  make deploy-copr       - Build SRPM & upload to Fedora Copr"
	@echo "  make deploy-snap       - Build and publish snap to Snap Store (edge channel)"
	@echo "  make deploy-docs-repo  - Stage packages into local sysmanage-docs repo"
	@echo "  make release-local     - Full release pipeline with interactive confirmation"
	@echo ""
	@echo "Platform-specific notes:"
	@echo "  make install-dev auto-detects your platform and installs appropriate tools:"
	@echo "    Ubuntu/Debian: debhelper, dpkg-buildpackage, lintian, snapcraft, etc."
	@echo "    CentOS/RHEL/Fedora: rpm-build, rpmdevtools, python3-devel, etc."
	@echo "    Windows: WiX Toolset v4 (for MSI creation)"
	@echo "    OpenBSD: Python packages (websockets, yaml, aiohttp, cryptography, sqlalchemy, alembic)"
	@echo "    FreeBSD: pkgconf, rust (for package creation and cryptography compilation)"
	@echo "    NetBSD: No additional tools needed (uses pkg_create)"
	@echo "  BSD users: install-dev checks for C tracer dependencies"
	@echo "    OpenBSD: gcc, py3-cffi (plus all Python deps as pre-built packages)"
	@echo "    NetBSD: gcc14, py312-cffi"
	@echo ""
	@echo "Release & versioning:"
	@echo "  make release           - Cut a release: bump version markers, lint, commit, tag, push."
	@echo "                           CI builds the installers from the pushed tag."
	@echo "                           Auto-increments the last component (3.5.1.26 -> 3.5.1.27)."
	@echo "                           New series: make release VERSION=3.6.0.0  (4 parts required)"
	@echo "                           Refuses to run on a dirty tree or with untracked source."
	@echo "                           Flags: DRY_RUN=1 YES=1 SKIP_LINT=1 MSG=... ALLOW_DIRTY=1 ALLOW_UNTRACKED=1"
	@echo "  make force-release     - make release without `make lint` and past the pre-commit/pre-push hooks."
	@echo "                           Optional VERSION=x.x.x.x; CI still tests the tag before publishing."
	@echo "  make lint-version      - Check every on-disk version marker against the latest release tag"
	@echo "  make lint-version-fix  - Surgically update drifted version markers (leaves them unstaged)"
	@echo "  make release-local     - Full LOCAL release pipeline (build + publish), interactive"
	@echo ""
	@echo "i18n / translation (gettext .po/.mo):"
	@echo "  make i18n-fix          - THE fix-it command: extract, merge, requeue, translate, compile, re-verify."
	@echo "                           Needs the GPU service: make i18n-fix SERVICE=http://<host>:8765"
	@echo "  make translate         - Fill empty msgstr from the GPU service"
	@echo "  make translate-dry     - Same, but report what WOULD be sent; writes nothing"
	@echo "  make translate-check   - Offline completeness gate: fail if any locale has gaps"
	@echo "  make i18n-validate     - Every _() msgid in code is translated; fuzzy budget respected"
	@echo "  make i18n-extract      - Scan source _() strings into messages.pot"
	@echo "  make i18n-merge        - Merge .pot into locale .po (adds msgids, clears fuzzy, seeds English)"
	@echo "  make i18n-compile      - Compile .po into the runtime .mo (installers depend on this)"
	@echo "  make i18n-strip-fuzzy  - Turn every fuzzy entry into a clean untranslated gap"
	@echo "  make i18n-strict       - Catch English-identical, stale and wrong-language values"
	@echo "  make i18n-verify       - Every translation proven (ledger + deterministic checks)"
	@echo "  make i18n-verify-run   - Verify unledgered translations (needs SERVICE=)"
	@echo "  make i18n-markup       - Markup/structure gate (tags and entities must survive translation)"
	@echo "  make i18n-markup-fix   - Requeue and refill values that fail the markup gate"
	@echo "  make i18n-check-english - Deterministic, network-free placeholder-integrity gate"
	@echo "  make i18n-check-coverage - Gate gettext coverage"
	@echo "  make i18n-check-msgid-style - Gate the SHAPE of msgids"
	@echo ""
	@echo "Lint & guard targets (all run by 'make lint'):"
	@echo "  make lint-file-length  - No source file over 1000 lines (scripts/ exempt)"
	@echo "  make lint-freebsd-port - Lint the FreeBSD port skeleton, which CI never builds"
	@echo "  make clean-whitespace  - Strip trailing whitespace from Python files"
	@echo "  make check-syntax      - Quick syntax-only check of the source tree"
	@echo ""
	@echo "Setup, dev and test helpers:"
	@echo "  make setup-venv        - Create the .venv used by every other target"
	@echo "  make install-hooks     - Point core.hooksPath at the in-repo .githooks/"
	@echo "  make run-dev           - Run the agent in development mode (verbose)"
	@echo "  make coverage          - Test coverage report"
	@echo "  make install-dev-rpm   - Install RPM build deps (CentOS/RHEL/Fedora)"
	@echo "  make install-dev-rpm-suse - Install RPM build deps (openSUSE/SLES)"
	@echo ""
	@echo "More packaging:"
	@echo "  make installer-pkg     - Build the macOS .pkg installer"
	@echo "  make installer-rpm-suse - Build the openSUSE/SLES .rpm"
	@echo "  make snap-strict-publish - Publish the strict snap to the store (edge channel)"
	@echo "  make flatpak           - Build the Flatpak package"
	@echo "  make flatpak-install / flatpak-uninstall / flatpak-clean - Flatpak lifecycle"
	@echo ""
	@echo "Privilege Levels:"
	@echo "  unprivileged - Runs as regular user (default for security)"
	@echo "                 ✓ System monitoring, reporting"
	@echo "                 ✗ Package management, system changes"
	@echo ""
	@echo "  privileged   - Runs with elevated permissions"
	@echo "                 ✓ Full functionality including package management"
	@echo "                 ⚠ Requires sudo/doas access"

# Virtual environment activation
VENV = .venv
# The pip `make installer-deb` / `installer-rpm` download wheels with: the
# project venv's, else the system's.
LOCAL_PIP = $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python -m pip,pip3)
# The release `make installer-rpm` builds for, as the release job does:
# 9 (--define "el9 1"), 8 (adds dist .el8) or azl3.
RPM_EL ?= 9
# The RPM targets' rpmsign calls add --rpmv4 where rpmsign has it (rpm 6): it signs a
# v6 package only in a header rpm 4 (EL, SUSE) cannot read, so gpgcheck=1
# took it for unsigned.
# Every rpmbuild passes --define "_rpmformat 4" so rpm 6 builds the v4 package
# format (rpm 6 defaults to v6) that EL8, EL9, azl3 and SUSE's rpm 4 read; rpm 4
# has no such macro and ignores the define.
# The scanners live in their OWN venvs (see the .safety-venv / .semgrep-venv
# targets): safety pins filelock<4.0 and semgrep pins mcp==1.29.0 and
# wcmatch~=8.3, all with open advisories, so co-installed they failed the
# pip-audit gate over .venv on the tools' dependencies rather than ours.
SAFETY_VENV = .venv-safety
SEMGREP_VENV = .venv-semgrep

# Platform detection and variable setup
ifeq ($(OS),Windows_NT)
    # Windows-specific paths and commands
    # Pin cmd.exe so make's Windows shell is deterministic and independent of PATH.
    # (A stray sh.exe on PATH would otherwise flip make to a POSIX shell and break
    # the cmd-batch recipes.) The Unix branch keeps the default /bin/sh.
    SHELL := cmd.exe
    .SHELLFLAGS := /c
    PYTHON = "$(VENV)/Scripts/python.exe"
    PIP = "$(VENV)/Scripts/pip.exe"
    SEMGREP = semgrep
    SAFETY_PY = "$(SAFETY_VENV)/Scripts/python.exe"
    RM = rmdir /s /q
    PYTHON_CMD = python
    VENV_ACTIVATE = $(VENV)/Scripts/activate
    NULL_REDIRECT = >nul 2>&1
    SHELL_TEST = if exist
    SHELL_AND = &&
    DEL_CMD = del /q
else
    # Unix/BSD/Linux defaults (works on FreeBSD)
    PYTHON = $(VENV)/bin/python
    PIP = $(VENV)/bin/pip
    SEMGREP = $(SEMGREP_VENV)/bin/semgrep
    SAFETY_PY = $(SAFETY_VENV)/bin/python
    RM = rm -rf
    # Prefer a plain ``python3``; on systems that only ship a versioned binary
    # (e.g. NetBSD, where the interpreter is ``python3.13`` with no ``python3``
    # symlink) fall back to the newest versioned one. No-op where ``python3``
    # exists (Linux/macOS/FreeBSD), so this doesn't change those platforms.
    PYTHON_CMD = $(shell for p in python3 python3.14 python3.13 python3.12 python3.11; do command -v $$p >/dev/null 2>&1 && { echo $$p; exit 0; }; done; echo python3)
    VENV_ACTIVATE = $(VENV)/bin/activate
    NULL_REDIRECT = 2>/dev/null
    SHELL_TEST = if [ -f
    SHELL_AND = ] ; then
    DEL_CMD = rm -f
endif

# A venv made by a Python this system no longer has -- an OS upgrade replaced
# the interpreter (OpenBSD 7.9 -> 8.0 swapped 3.13 for 3.14) -- still has a
# bin/python, but its packages sit under lib/python<old>/ and nothing imports,
# while its activate file keeps make from ever rebuilding it.  Such a venv is
# removed here (with what records its packages as installed), so the rules
# below rebuild it on this run.
ifneq ($(OS),Windows_NT)
stale_venv = $(shell d=$(1); [ -f "$$d/pyvenv.cfg" ] || exit 0; \
	cfg=$$(sed -n 's/^version[_a-z]* *= *\([0-9]*\.[0-9]*\).*/\1/p' "$$d/pyvenv.cfg" | head -1); \
	run=$$("$$d/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null); \
	if [ -z "$$run" ] || [ "$$cfg" != "$$run" ]; then echo "$$d"; fi)
STALE_VENVS := $(strip $(call stale_venv,$(VENV)) $(call stale_venv,$(SAFETY_VENV)) $(call stale_venv,$(SEMGREP_VENV)))
ifneq ($(STALE_VENVS),)
$(info [INFO] Rebuilding virtual environment(s) made by a Python this system no longer has: $(STALE_VENVS))
$(shell rm -rf $(STALE_VENVS) $(if $(filter $(SAFETY_VENV),$(STALE_VENVS)),.safety-venv) $(if $(filter $(SEMGREP_VENV),$(STALE_VENVS)),.semgrep-venv))
endif
endif

# Create or repair virtual environment
$(VENV_ACTIVATE):
	@echo "Creating/repairing virtual environment..."
ifeq ($(OS),Windows_NT)
	@if exist $(VENV) $(RM) $(VENV) $(NULL_REDIRECT) || echo.
	@$(PYTHON_CMD) -m venv $(VENV)
	@$(PIP) install --require-hashes -r requirements-lock-pip.txt
	@if exist requirements.txt $(PIP) install -r requirements.txt
else
	@$(RM) $(VENV) $(NULL_REDIRECT) || true
	@$(PYTHON_CMD) -m venv $(VENV)
	@$(PYTHON) -m pip install --require-hashes -r requirements-lock-pip.txt
	@if [ -f requirements.txt ]; then $(PYTHON) -m pip install -c constraints-test.txt -r requirements.txt; fi
endif

setup-venv: $(VENV_ACTIVATE)

# Activate the in-repo .githooks/ directory by pointing
# core.hooksPath at it.  Idempotent and silently no-ops when run
# outside a git working tree (e.g. from a tarball extract during
# an offline build).  install-dev calls this as its final step,
# so most contributors never invoke it directly.
install-hooks:
ifeq ($(OS),Windows_NT)
	@if exist .git ( \
		git config core.hooksPath .githooks && \
		echo [OK] Git hooks installed ^(core.hooksPath = .githooks^) \
	) else ( \
		echo [INFO] Not in a git working tree -- skipping hook install. \
	)
else
	@if git rev-parse --git-dir >/dev/null 2>&1; then \
		git config core.hooksPath .githooks; \
		chmod +x .githooks/* 2>/dev/null || true; \
		echo "[OK] Git hooks installed (core.hooksPath = .githooks)"; \
		echo "Active hooks:"; \
		ls -1 .githooks/ 2>/dev/null | grep -v '^README' | sed 's/^/  /' || true; \
	else \
		echo "[INFO] Not in a git working tree -- skipping hook install."; \
	fi
endif

# Install development dependencies (auto-detects platform)
install-dev: setup-venv install-hooks
	@echo "Installing Python development dependencies..."
ifeq ($(OS),Windows_NT)
	@$(PYTHON) scripts/install-dev-deps.py
	@powershell -ExecutionPolicy Bypass -File scripts\install-wix.ps1 || echo.
else
	@if [ -f /etc/redhat-release ]; then \
		echo "[INFO] Red Hat-based system detected - checking for RPM build tools..."; \
		MISSING_PKGS=""; \
		command -v rpmbuild >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpm-build"; \
		command -v rpmdev-setuptree >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpmdevtools"; \
		rpm -q python3-devel >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-devel"; \
		rpm -q python3-setuptools >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-setuptools"; \
		if [ -n "$$MISSING_PKGS" ]; then \
			echo "Missing packages:$$MISSING_PKGS"; \
			echo "Installing RPM build tools..."; \
			if command -v dnf >/dev/null 2>&1; then \
				echo "Running: sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync"; \
				sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync || \
				echo "[WARNING] Could not install RPM build tools. Run manually: sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync"; \
			else \
				echo "Running: sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync"; \
				sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync || \
				echo "[WARNING] Could not install RPM build tools. Run manually: sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools rsync"; \
			fi; \
		else \
			echo "✓ All RPM build tools already installed"; \
		fi; \
		echo "[INFO] Checking for KVM host tooling (only used when this agent manages KVM child hosts)..."; \
		MISSING_KVM=""; \
		(command -v genisoimage >/dev/null 2>&1 || command -v mkisofs >/dev/null 2>&1 || command -v xorrisofs >/dev/null 2>&1) || MISSING_KVM="$$MISSING_KVM genisoimage"; \
		command -v qemu-img >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM qemu-img"; \
		command -v virt-install >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM virt-install"; \
		command -v virsh >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM libvirt-client"; \
		if [ -n "$$MISSING_KVM" ]; then \
			echo "Missing KVM host tools:$$MISSING_KVM"; \
			echo "These are required when the SysManage server dispatches a KVM"; \
			echo "create/delete/networking plan to this agent (Phase 10.1)."; \
			if command -v dnf >/dev/null 2>&1; then \
				echo "Running: sudo dnf install -y$$MISSING_KVM"; \
				sudo dnf install -y $$MISSING_KVM || \
				echo "[WARNING] Could not install KVM host tools. Run manually: sudo dnf install -y$$MISSING_KVM"; \
			else \
				echo "Running: sudo yum install -y$$MISSING_KVM"; \
				sudo yum install -y $$MISSING_KVM || \
				echo "[WARNING] Could not install KVM host tools. Run manually: sudo yum install -y$$MISSING_KVM"; \
			fi; \
		else \
			echo "✓ All KVM host tools already installed"; \
		fi; \
		echo "[INFO] Checking for Flatpak build tools..."; \
		MISSING_FLATPAK=""; \
		if ! command -v flatpak >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak"; \
		fi; \
		if ! command -v flatpak-builder >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak-builder"; \
		fi; \
		if [ -n "$$MISSING_FLATPAK" ]; then \
			echo "Missing Flatpak tools:$$MISSING_FLATPAK"; \
			echo "Installing Flatpak build tools..."; \
			if command -v dnf >/dev/null 2>&1; then \
				echo "Running: sudo dnf install -y flatpak flatpak-builder"; \
				sudo dnf install -y flatpak flatpak-builder || { \
					echo "[WARNING] Could not install Flatpak tools. Run manually: sudo dnf install -y flatpak flatpak-builder"; \
				}; \
			else \
				echo "Running: sudo yum install -y flatpak flatpak-builder"; \
				sudo yum install -y flatpak flatpak-builder || { \
					echo "[WARNING] Could not install Flatpak tools. Run manually: sudo yum install -y flatpak flatpak-builder"; \
				}; \
			fi; \
		else \
			echo "✓ Flatpak build tools already installed"; \
		fi; \
		if command -v flatpak >/dev/null 2>&1; then \
			if ! flatpak remote-list --user | grep -q flathub; then \
				echo "Adding Flathub repository (user)..."; \
				flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo || { \
					echo "[WARNING] Could not add Flathub repository"; \
				}; \
			else \
				echo "✓ Flathub repository already configured (user)"; \
			fi; \
		fi; \
	elif [ -f /etc/os-release ] && grep -qE "^ID=\"?(opensuse-leap|opensuse-tumbleweed|sles)\"?" /etc/os-release; then \
		echo "[INFO] openSUSE/SLES detected - checking for RPM build tools..."; \
		MISSING_PKGS=""; \
		command -v rpmbuild >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpm-build"; \
		command -v rpmdev-setuptree >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpmdevtools"; \
		rpm -q python311-devel >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python311-devel"; \
		rpm -q python3-setuptools >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-setuptools"; \
		if [ -n "$$MISSING_PKGS" ]; then \
			echo "Missing packages:$$MISSING_PKGS"; \
			echo "Installing RPM build tools..."; \
			echo "Running: sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools rsync"; \
			sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools rsync || \
			echo "[WARNING] Could not install RPM build tools. Run manually: sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools rsync"; \
		else \
			echo "✓ All RPM build tools already installed"; \
		fi; \
		echo "[INFO] Checking for KVM host tooling (only used when this agent manages KVM child hosts)..."; \
		MISSING_KVM=""; \
		(command -v genisoimage >/dev/null 2>&1 || command -v mkisofs >/dev/null 2>&1 || command -v xorrisofs >/dev/null 2>&1) || MISSING_KVM="$$MISSING_KVM genisoimage"; \
		command -v qemu-img >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM qemu-tools"; \
		command -v virt-install >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM virt-install"; \
		command -v virsh >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM libvirt-client"; \
		if [ -n "$$MISSING_KVM" ]; then \
			echo "Missing KVM host tools:$$MISSING_KVM"; \
			echo "These are required when the SysManage server dispatches a KVM"; \
			echo "create/delete/networking plan to this agent (Phase 10.1)."; \
			echo "Running: sudo zypper install -y$$MISSING_KVM"; \
			sudo zypper install -y $$MISSING_KVM || \
			echo "[WARNING] Could not install KVM host tools. Run manually: sudo zypper install -y$$MISSING_KVM"; \
		else \
			echo "✓ All KVM host tools already installed"; \
		fi; \
		echo "[INFO] Checking for Flatpak build tools..."; \
		MISSING_FLATPAK=""; \
		if ! command -v flatpak >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak"; \
		fi; \
		if ! command -v flatpak-builder >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak-builder"; \
		fi; \
		if [ -n "$$MISSING_FLATPAK" ]; then \
			echo "Missing Flatpak tools:$$MISSING_FLATPAK"; \
			echo "Installing Flatpak build tools..."; \
			echo "Running: sudo zypper install -y flatpak flatpak-builder"; \
			sudo zypper install -y flatpak flatpak-builder || { \
				echo "[WARNING] Could not install Flatpak tools. Run manually: sudo zypper install -y flatpak flatpak-builder"; \
			}; \
		else \
			echo "✓ Flatpak build tools already installed"; \
		fi; \
		if command -v flatpak >/dev/null 2>&1; then \
			if ! flatpak remote-list --user | grep -q flathub; then \
				echo "Adding Flathub repository (user)..."; \
				flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo || { \
					echo "[WARNING] Could not add Flathub repository"; \
				}; \
			else \
				echo "✓ Flathub repository already configured (user)"; \
			fi; \
		fi; \
	elif [ "$$(uname -s)" = "Linux" ] && [ -f /etc/lsb-release ] && grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "[INFO] Ubuntu/Debian detected - checking for packaging build tools..."; \
		MISSING_PKGS=""; \
		command -v dpkg-buildpackage >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS devscripts"; \
		dpkg -l dh-python 2>/dev/null | grep -q "^ii" || MISSING_PKGS="$$MISSING_PKGS dh-python"; \
		dpkg -l python3-all 2>/dev/null | grep -q "^ii" || MISSING_PKGS="$$MISSING_PKGS python3-all"; \
		dpkg -l debhelper 2>/dev/null | grep -q "^ii" || MISSING_PKGS="$$MISSING_PKGS debhelper"; \
		dpkg -l lintian 2>/dev/null | grep -q "^ii" || MISSING_PKGS="$$MISSING_PKGS lintian"; \
		if [ -n "$$MISSING_PKGS" ]; then \
			echo "Missing packages:$$MISSING_PKGS"; \
			echo "Installing Debian packaging build tools..."; \
			echo "Running: sudo apt-get install -y debhelper dh-python python3-all python3-setuptools build-essential devscripts lintian"; \
			sudo apt-get update && sudo apt-get install -y debhelper dh-python python3-all python3-setuptools build-essential devscripts lintian || \
			echo "[WARNING] Could not install packaging tools. Run manually: sudo apt-get install -y debhelper dh-python python3-all python3-setuptools build-essential devscripts lintian"; \
		else \
			echo "✓ All packaging build tools already installed"; \
		fi; \
		echo "[INFO] Checking for KVM host tooling (only used when this agent manages KVM child hosts)..."; \
		MISSING_KVM=""; \
		(command -v genisoimage >/dev/null 2>&1 || command -v mkisofs >/dev/null 2>&1 || command -v xorrisofs >/dev/null 2>&1) || MISSING_KVM="$$MISSING_KVM genisoimage"; \
		command -v qemu-img >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM qemu-utils"; \
		command -v virt-install >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM virtinst"; \
		command -v virsh >/dev/null 2>&1 || MISSING_KVM="$$MISSING_KVM libvirt-clients"; \
		if [ -n "$$MISSING_KVM" ]; then \
			echo "Missing KVM host tools:$$MISSING_KVM"; \
			echo "These are required when the SysManage server dispatches a KVM"; \
			echo "create/delete/networking plan to this agent (Phase 10.1)."; \
			echo "Running: sudo apt-get install -y$$MISSING_KVM"; \
			sudo apt-get install -y $$MISSING_KVM || \
			echo "[WARNING] Could not install KVM host tools. Run manually: sudo apt-get install -y$$MISSING_KVM"; \
		else \
			echo "✓ All KVM host tools already installed"; \
		fi; \
		echo "[INFO] Checking for Python build dependencies (for strict snap)..."; \
		MISSING_PYTHON_DEPS=""; \
		dpkg -l libssl-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS libssl-dev"; \
		dpkg -l zlib1g-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS zlib1g-dev"; \
		dpkg -l libncurses5-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS libncurses5-dev"; \
		dpkg -l libreadline-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS libreadline-dev"; \
		dpkg -l libsqlite3-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS libsqlite3-dev"; \
		dpkg -l libffi-dev 2>/dev/null | grep -q "^ii" || MISSING_PYTHON_DEPS="$$MISSING_PYTHON_DEPS libffi-dev"; \
		if [ -n "$$MISSING_PYTHON_DEPS" ]; then \
			echo "Missing Python build dependencies:$$MISSING_PYTHON_DEPS"; \
			echo "Installing Python build dependencies for strict snap..."; \
			echo "Running: sudo apt-get install -y libssl-dev zlib1g-dev libncurses5-dev libncursesw5-dev libreadline-dev libsqlite3-dev libgdbm-dev libdb-dev libbz2-dev libexpat1-dev liblzma-dev libffi-dev uuid-dev wget"; \
			sudo apt-get install -y libssl-dev zlib1g-dev libncurses5-dev libncursesw5-dev libreadline-dev libsqlite3-dev libgdbm-dev libdb-dev libbz2-dev libexpat1-dev liblzma-dev libffi-dev uuid-dev wget || \
			echo "[WARNING] Could not install Python build dependencies. Run manually: sudo apt-get install -y libssl-dev zlib1g-dev libncurses5-dev libncursesw5-dev libreadline-dev libsqlite3-dev libgdbm-dev libdb-dev libbz2-dev libexpat1-dev liblzma-dev libffi-dev uuid-dev wget"; \
		else \
			echo "✓ All Python build dependencies already installed"; \
		fi; \
		echo "[INFO] Checking for Snap build tools..."; \
		LXD_GROUP_ADDED=0; \
		if ! command -v snap >/dev/null 2>&1; then \
			echo "snapd not found - installing..."; \
			echo "Running: sudo apt-get install -y snapd"; \
			sudo apt-get install -y snapd || { \
				echo "[WARNING] Could not install snapd. Run manually: sudo apt-get install -y snapd"; \
			}; \
			echo "Ensuring snapd service is enabled and started..."; \
			sudo systemctl enable --now snapd.socket || true; \
			sudo systemctl start snapd || true; \
			echo "Waiting for snapd to initialize..."; \
			sleep 5; \
		fi; \
		if ! command -v snapcraft >/dev/null 2>&1; then \
			echo "snapcraft not found - installing via snap..."; \
			echo "Running: sudo snap install snapcraft --classic"; \
			sudo snap install snapcraft --classic || { \
				echo "[WARNING] Could not install snapcraft. Run manually: sudo snap install snapcraft --classic"; \
			}; \
		else \
			echo "✓ snapcraft already installed"; \
		fi; \
		LXD_NEEDS_REINSTALL=0; \
		if ! snap list lxd >/dev/null 2>&1; then \
			echo "LXD not found - installing via snap..."; \
			echo "Running: sudo snap install lxd"; \
			sudo snap install lxd || { \
				echo "[WARNING] Could not install lxd. Run manually: sudo snap install lxd"; \
			}; \
			LXD_NEEDS_REINSTALL=1; \
		else \
			echo "✓ LXD already installed"; \
		fi; \
		CURRENT_USER=$$(whoami); \
		if ! groups $$CURRENT_USER | grep -q '\blxd\b'; then \
			echo "Adding $$CURRENT_USER to lxd group..."; \
			echo "Running: sudo usermod -aG lxd $$CURRENT_USER"; \
			sudo usermod -aG lxd $$CURRENT_USER || { \
				echo "[WARNING] Could not add user to lxd group. Run manually: sudo usermod -aG lxd $$CURRENT_USER"; \
			}; \
			echo "✓ User $$CURRENT_USER added to lxd group"; \
			LXD_GROUP_ADDED=1; \
		else \
			echo "✓ User $$CURRENT_USER already in lxd group"; \
		fi; \
		if [ "$$LXD_NEEDS_REINSTALL" -eq 1 ] || ! sudo lxd init --dump >/dev/null 2>&1; then \
			echo "Initializing LXD with automatic configuration..."; \
			echo "Running: sudo lxd init --auto"; \
			sudo lxd init --auto || { \
				echo "[WARNING] Could not initialize LXD. Run manually: sudo lxd init --auto"; \
			}; \
			echo "✓ LXD initialized"; \
		else \
			echo "✓ LXD already initialized"; \
		fi; \
		if command -v snap >/dev/null 2>&1 && command -v snapcraft >/dev/null 2>&1; then \
			echo "✓ All Snap build tools installed"; \
		fi; \
		if [ "$$LXD_GROUP_ADDED" -eq 1 ]; then \
			echo "$$LXD_GROUP_ADDED" > /tmp/.sysmanage-lxd-group-added-$$$$.tmp; \
		fi; \
		echo "[INFO] Checking for Flatpak build tools..."; \
		MISSING_FLATPAK=""; \
		if ! command -v flatpak >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak"; \
		fi; \
		if ! command -v flatpak-builder >/dev/null 2>&1; then \
			MISSING_FLATPAK="$$MISSING_FLATPAK flatpak-builder"; \
		fi; \
		if [ -n "$$MISSING_FLATPAK" ]; then \
			echo "Missing Flatpak tools:$$MISSING_FLATPAK"; \
			echo "Installing Flatpak build tools..."; \
			echo "Running: sudo apt-get install -y flatpak flatpak-builder"; \
			sudo apt-get install -y flatpak flatpak-builder || { \
				echo "[WARNING] Could not install Flatpak tools. Run manually: sudo apt-get install -y flatpak flatpak-builder"; \
			}; \
		else \
			echo "✓ Flatpak build tools already installed"; \
		fi; \
		if command -v flatpak >/dev/null 2>&1; then \
			if ! flatpak remote-list --user | grep -q flathub; then \
				echo "Adding Flathub repository (user)..."; \
				flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo || { \
					echo "[WARNING] Could not add Flathub repository"; \
				}; \
			else \
				echo "✓ Flathub repository already configured (user)"; \
			fi; \
		fi; \
	fi
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		echo "[INFO] macOS detected - checking for packaging tools..."; \
		command -v pkgbuild >/dev/null 2>&1 || { \
			echo "[ERROR] pkgbuild not found. Please install Xcode Command Line Tools:"; \
			echo "        xcode-select --install"; \
			exit 1; \
		}; \
		command -v productbuild >/dev/null 2>&1 || { \
			echo "[ERROR] productbuild not found. Please install Xcode Command Line Tools:"; \
			echo "        xcode-select --install"; \
			exit 1; \
		}; \
		echo "✓ All macOS packaging tools available"; \
		$(PYTHON) scripts/install-dev-deps.py; \
	elif [ "$$(uname -s)" = "OpenBSD" ]; then \
		echo "[INFO] OpenBSD detected - installing Python dependencies as packages..."; \
		MISSING_PKGS=""; \
		pkg_info -e py3-websockets || MISSING_PKGS="$$MISSING_PKGS py3-websockets"; \
		pkg_info -e py3-yaml || MISSING_PKGS="$$MISSING_PKGS py3-yaml"; \
		pkg_info -e py3-aiohttp || MISSING_PKGS="$$MISSING_PKGS py3-aiohttp"; \
		pkg_info -e py3-cryptography || MISSING_PKGS="$$MISSING_PKGS py3-cryptography"; \
		pkg_info -e py3-sqlalchemy || MISSING_PKGS="$$MISSING_PKGS py3-sqlalchemy"; \
		pkg_info -e py3-alembic || MISSING_PKGS="$$MISSING_PKGS py3-alembic"; \
		if [ -n "$$MISSING_PKGS" ]; then \
			echo "Missing packages:$$MISSING_PKGS"; \
			echo "Installing Python dependencies..."; \
			echo "Running: doas pkg_add$$MISSING_PKGS"; \
			doas pkg_add$$MISSING_PKGS || \
			echo "[WARNING] Could not install packages. Run manually: doas pkg_add$$MISSING_PKGS"; \
		else \
			echo "✓ All Python dependencies already installed"; \
		fi; \
		sh scripts/link-openbsd-package.sh $(PYTHON) py3-cryptography '?py3-grpcio' || exit 1; \
		$(PYTHON) scripts/install-dev-deps.py; \
	elif [ "$$(uname -s)" = "NetBSD" ]; then \
		echo "[INFO] NetBSD detected - configuring for grpcio + cryptography build..."; \
		if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$$HOME/.cargo/bin/cargo" ]; then \
			echo "[INFO] Rust not found - installing (needed to build cryptography from source)..."; \
			SU=$$(command -v sudo 2>/dev/null || command -v doas 2>/dev/null); \
			$$SU pkgin -y install rust || $$SU pkg_add rust || { \
				echo "[ERROR] Could not auto-install Rust. Install it manually, then re-run:  doas pkgin install rust"; \
				exit 1; \
			}; \
		fi; \
		export PATH="$$HOME/.cargo/bin:/usr/pkg/bin:$$PATH"; \
		if [ -d /usr/pkg/include/openssl ]; then export OPENSSL_DIR=/usr/pkg; \
		elif [ -d /usr/include/openssl ]; then export OPENSSL_DIR=/usr; fi; \
		echo "[INFO] Checking for package creation tools..."; \
		command -v pkg_create >/dev/null 2>&1 || { \
			echo "[ERROR] pkg_create not found. Please install pkgtools from pkgsrc."; \
			exit 1; \
		}; \
		echo "✓ NetBSD package creation tools ready"; \
		export TMPDIR=/var/tmp && \
		export CFLAGS="-I/usr/pkg/include" && \
		export CXXFLAGS="-std=c++17 -I/usr/pkg/include -fpermissive" && \
		export LDFLAGS="-L/usr/pkg/lib -Wl,-R/usr/pkg/lib" && \
		export GRPC_PYTHON_BUILD_SYSTEM_OPENSSL=1 && \
		export GRPC_PYTHON_BUILD_SYSTEM_ZLIB=1 && \
		export GRPC_PYTHON_BUILD_SYSTEM_CARES=1 && \
		$(PYTHON) scripts/install-dev-deps.py; \
	elif [ "$$(uname -s)" = "FreeBSD" ]; then \
		echo "[INFO] FreeBSD detected - installing package creation tools..."; \
		if ! command -v pkg >/dev/null 2>&1; then \
			echo "[ERROR] pkg not found. Please install pkg first."; \
			exit 1; \
		fi; \
		echo "[INFO] Checking for required package creation tools..."; \
		if ! pkg info -q pkgconf; then \
			echo "    Installing pkgconf for package creation..."; \
			sudo pkg install -y pkgconf; \
		fi; \
		if ! pkg info -q rust; then \
			echo "    Installing rust for cryptography compilation..."; \
			sudo pkg install -y rust; \
		fi; \
		if ! pkg info -q py311-cython; then \
			echo "    Installing py311-cython for coverage C tracer..."; \
			sudo pkg install -y py311-cython; \
		fi; \
		echo "✓ FreeBSD package creation tools ready"; \
		$(PYTHON) scripts/install-dev-deps.py; \
	else \
		$(PYTHON) scripts/install-dev-deps.py; \
	fi
endif
	@echo "Checking for BSD C tracer requirements..."
	@$(PYTHON) scripts/check-openbsd-deps.py
	@echo ""
	@echo "=== Optional: SonarQube/SonarCloud Setup ==="
	@echo "For code quality scanning with 'make sonarqube-scan', choose one option:"
	@echo ""
	@echo "  1. SonarCloud (recommended for CI/CD):"
	@echo "     - Sign up at https://sonarcloud.io and import this project"
	@echo "     - Generate a token and add to your environment:"
	@echo "       export SONAR_TOKEN=your_token_here"
	@echo ""
	@echo "  2. Local SonarQube (Docker auto-start):"
	@echo "     - Just run 'make sonarqube-scan' with Docker installed"
	@echo "     - A temporary SonarQube container will start automatically"
	@echo ""
	@echo "  3. Install scanner locally: make install-sonar-scanner"
	@echo ""
	@echo "Development environment setup complete!"
ifneq ($(OS),Windows_NT)
	@if [ -f /tmp/.sysmanage-lxd-group-added-*.tmp ]; then \
		echo ""; \
		echo "============================================================"; \
		echo "[IMPORTANT] LXD group membership change detected!"; \
		echo "============================================================"; \
		echo "You were added to the 'lxd' group during this installation."; \
		echo ""; \
		echo "For the group membership to take effect, you MUST log out"; \
		echo "and log back in before running 'make snap'."; \
		echo ""; \
		echo "The group change will NOT work in the current session,"; \
		echo "even if you run 'newgrp lxd'."; \
		echo ""; \
		echo "Please log out and log back in now, then run 'make snap'."; \
		echo "============================================================"; \
		echo ""; \
		rm -f /tmp/.sysmanage-lxd-group-added-*.tmp; \
	fi
endif

# Clean trailing whitespace from Python files (silent operation)
clean-whitespace: setup-venv
	@$(PYTHON) scripts/clean_whitespace.py

# Version-drift check: every on-disk version marker must equal the
# highest GitHub release tag (queried via curl, never git).  Offline
# runs soft-skip rather than fail so dev workflow isn't blocked.
lint-version:
	@echo "=== Version drift check ==="
	@$(PYTHON) scripts/check_version_drift.py $(if $(SYSMANAGE_RELEASE_VERSION),--version $(SYSMANAGE_RELEASE_VERSION))

# Surgically update drifted version markers to the current GitHub
# release tag.  Leaves changes unstaged.
lint-version-fix:
	@$(PYTHON) scripts/check_version_drift.py --fix

# One command to cut a release, in the ONLY order that works: bump the version
# markers, COMMIT, then TAG that commit, then push.  Cutting the tag first --
# which the old ritual required, because check_version_drift.py resolved the
# version from an already-existing tag -- leaves the tag on the commit BEFORE
# the work, and CI faithfully rebuilds that older tree.
#
#   make release VERSION=3.5.1.26
#   make release VERSION=3.5.1.26 MSG='Fixed OpenBSD and Flatpak'
#   make release VERSION=3.5.1.26 DRY_RUN=1     # run every guard, change nothing
#
# Refuses, loudly and BEFORE touching anything, when VERSION is not four numeric
# parts, when the tag already exists locally or on origin, when the version is
# not strictly newer than the highest tag known, or when an untracked file sits
# under the shipping source tree (git commit -a would silently skip it).
# The logic lives in scripts/release.py so it behaves identically on Windows,
# where make drives cmd.exe and test/grep/sed do not exist.
release:
	@$(PYTHON) scripts/release.py $(if $(VERSION),--version "$(VERSION)") $(if $(MSG),--message "$(MSG)") $(if $(DRY_RUN),--dry-run) $(if $(ALLOW_UNTRACKED),--allow-untracked) $(if $(ALLOW_DIRTY),--allow-dirty) $(if $(YES),--yes) $(if $(SKIP_LINT),--skip-lint)

# make release without `make lint`, and past git's pre-commit and pre-push
# hooks (as restate's force-release).  The same guards and confirmation;
# CI still tests the tagged commit before anything is published.
#   make force-release                      next version (last part + 1)
#   make force-release VERSION=3.5.1.26     an explicit version
force-release:
	@$(PYTHON) scripts/release.py --force $(if $(VERSION),--version "$(VERSION)") $(if $(MSG),--message "$(MSG)") $(if $(DRY_RUN),--dry-run) $(if $(ALLOW_UNTRACKED),--allow-untracked) $(if $(ALLOW_DIRTY),--allow-dirty) $(if $(YES),--yes)

# File-length gate: no source file may exceed 1000 lines (scripts/ exempt).
# Uniform across all SysManage repos; complements pylint max-module-lines.
# License-header gate: every source file carries our copyright notice and
# THIS repository's license (AGPL here; proprietary in Pro+, never crossed).
# The fix target adds missing headers and bumps a stale end year; a header
# naming the wrong license is reported for a person to correct.
# The test toolchain stays pinned (constraints-test.txt); see the script's docstring.
lint-test-constraints:
	@$(PYTHON) scripts/check_test_constraints.py

lint-license-headers:
	@$(PYTHON) scripts/check_license_headers.py

lint-license-headers-fix:
	@$(PYTHON) scripts/check_license_headers.py --fix

# Platform-parity matrix (parity/matrix.yaml): every command and periodic
# report x every platform, generated from the handler map, the capability
# probes run under each platform's facts, and parity/overrides.yaml.
# tests/test_parity_matrix.py fails while the committed file is stale.
# DOCS=../sysmanage-docs/data/parity.yaml also writes the docs site's copy.
parity-matrix:
	@$(PYTHON) scripts/build_parity_matrix.py --totals $(if $(DOCS),--docs "$(DOCS)")

parity-matrix-check:
	@$(PYTHON) scripts/build_parity_matrix.py --check
.PHONY: parity-matrix parity-matrix-check

lint-file-length:
	@echo "Checking file lengths (max 1000 lines; scripts/ + generated i18n exempt)..."
ifeq ($(OS),Windows_NT)
	@$(PYTHON) scripts/check_file_length.py
else
	@bad=$$(git ls-files '*.py' '*.pyx' '*.pxi' '*.ts' '*.tsx' '*.js' '*.jsx' \
		| grep -vE '(^|/)scripts/|-i18n\.ts$$' \
		| while read f; do \
			n=$$(wc -l < "$$f"); \
			if [ "$$n" -gt 1000 ]; then printf '  %6d  %s\n' "$$n" "$$f"; fi; \
		done); \
	if [ -n "$$bad" ]; then \
		echo "ERROR: source files exceed the 1000-line limit:"; \
		echo "$$bad"; \
		exit 1; \
	fi; \
	echo "[OK] all source files within 1000 lines"
endif

# Python linting
# The FreeBSD port skeleton is never built by CI -- it is rendered and
# tarballed -- so three defects sat in it unnoticed until a 2026-08-07 review
# ahead of a possible ports-tree submission: pre-2021 $FreeBSD$/Created-by
# keywords, USE_PYTHON=autoplist on a NO_BUILD hand-install port, and a
# 3-line pkg-plist against ~290 staged files.  This catches that class on
# Linux.  It is NOT a substitute for portlint -AC / poudriere testport on a
# real FreeBSD host, which remain the bar before submitting upstream.
lint-freebsd-port:
	@$(PYTHON) scripts/check_freebsd_port.py

# The OpenBSD package's PLIST lists every agent module; a new module missing
# from it only failed in the OpenBSD and NetBSD VM runs (2026-12-23).
lint-openbsd-plist:
	@$(PYTHON) -m pytest -q -p no:cacheprovider tests/test_openbsd_plist.py \
		|| { echo 'Fix: python3 installer/openbsd/generate-plist.py, then commit installer/openbsd/pkg/PLIST.'; exit 1; }

lint: lint-file-length lint-openbsd-plist lint-license-headers lint-test-constraints format-python i18n-validate i18n-check-msgid-style i18n-check-coverage i18n-check-english i18n-strict i18n-verify i18n-markup translate-check lint-version lint-freebsd-port lint-hidden-chars lint-opaque-content lint-malware-self-match lint-harden-runner lint-security-matrix lint-complexity lint-codebase-rules lint-requirements-lock
	@echo "=== Python Linting ==="
	@echo "Running pylint..."
ifeq ($(OS),Windows_NT)
	@$(PYTHON) -m pylint main.py src/ tests/ --rcfile=.pylintrc
else
	@$(PYTHON) -m pylint main.py src/ tests/ --rcfile=.pylintrc
endif
	@echo "[OK] Python linting completed"

# i18n: extract _(...) calls from src/, verify translations exist in
# every locale .po within budget, fail otherwise.  Run ``make i18n-extract``
# then ``make i18n-merge`` to refresh the .pot template and merge new
# msgids into all locales; ``make i18n-compile`` rebuilds .mo files.
# Strict gate: a translation byte-identical to its English msgid.  Invisible to
# i18n-validate (the entry exists) and translate-check (it is not [TODO]), so
# it renders English forever with every gate green.  Escape hatch:
# i18n-allow.txt.  Mirrors the same target in the other three repos.
# Gate the SHAPE of gettext msgids.  pybabel only extracts string LITERALS, so
# a msgid held in a module constant (or a lookup key used as the msgid) never
# reaches a catalog and renders English -- or leaks the raw key -- in every
# locale, with every other i18n gate green.  Mark deferred msgids with N_().
# The extractor must SEE every file with translatable text (see the script).
i18n-check-coverage: setup-venv
	@$(PYTHON) scripts/i18n_check_coverage.py

i18n-check-msgid-style: setup-venv
	@$(PYTHON) scripts/i18n_check_msgid_style.py \
		--source-root src --locales src/i18n/locales

# Guard: the ENGLISH catalog must translate English to itself.
# On 2026-08-13, 347 entries in the agent's en.po had msgstrs belonging to other
# msgids -- "Error detecting antivirus" rendered as "Error detecting partitions"
# -- and because `make translate` translates the English msgstr, all 13 locales
# inherited the wrong message. Every existing gate asks "is anything missing?";
# the file was 100%% complete. Completeness was never the problem.
i18n-check-english:
	@echo "=== i18n English identity check ==="
	@$(PYTHON) scripts/i18n_check_english_identity.py

# Structure gate. i18n-validate asks "is the key there?", the completeness gates
# ask "is it non-empty?", i18n-strict asks "is it English or stale?" -- none of
# them looks at the MARKUP, so a translation that dropped its <code>/<strong>
# tags passes them all and renders wrongly only for readers of that language.
# 660 such values were found in sysmanage-docs on 2026-08-14.
i18n-markup: setup-venv
	@echo "=== i18n markup (tags preserved from English) ==="
	@$(PYTHON) scripts/i18n_check_markup.py
	@echo "[OK] i18n markup gate passed"

# Translation verifier (scripts/i18n_verify.py).  i18n-strict and its siblings
# each catch one KIND of bad translation found in the past; this one asks the
# opposite question -- has every translated value been PROVEN good?  It fails
# on any value that is not in the ledger (.i18n-verified) for its exact
# English + translation, or that fails the deterministic checks
# (scripts/i18n_quality.py: English left in, list literals, pipeline markers,
# broken placeholders).  i18n-verify-run fills the ledger and needs the GPU
# translation service; `make translate` runs it on what it writes.
i18n-verify: setup-venv
	@echo "=== i18n verify (every translation proven, not merely defect-free) ==="
	@$(PYTHON) scripts/i18n_verify.py

i18n-verify-run: setup-venv
	@$(PYTHON) scripts/i18n_verify.py --service "$(SERVICE)"

i18n-strict: setup-venv
	@echo "=== i18n strict (English-identical) ==="
	@$(PYTHON) scripts/i18n_strict.py
	@echo "[OK] i18n strict gate passed"

i18n-validate: setup-venv
	@echo "=== i18n validation ==="
	@$(PYTHON) scripts/i18n_validate.py --validate
	@echo "[OK] i18n validation completed"

i18n-extract: setup-venv
	@$(PYTHON) scripts/i18n_validate.py --extract

i18n-merge: setup-venv
	@$(PYTHON) scripts/i18n_validate.py --merge

# i18n translation backfill via the GPU translation service (lives in the
# sysmanage repo at scripts/translation-service/).  Idempotent: only empty
# msgstr gaps are sent, so re-run any time to fill new strings.  Point at your
# running service with either:
#   export TRANSLATION_SERVICE_URL=http://beast:8765
#   or:  make translate SERVICE=http://beast:8765
SERVICE ?= $(or $(TRANSLATION_SERVICE_URL),http://localhost:8765)

translate: setup-venv
	@$(PYTHON) -c "import polib" $(NULL_REDIRECT) || $(PYTHON) -m pip install --quiet polib==1.2.0
	@$(PYTHON) scripts/translate_i18n.py --service "$(SERVICE)" --fail-on-gaps
	@$(MAKE) --no-print-directory i18n-verify-run SERVICE="$(SERVICE)"

translate-dry: setup-venv
	@$(PYTHON) -c "import polib" $(NULL_REDIRECT) || $(PYTHON) -m pip install --quiet polib==1.2.0
	@$(PYTHON) scripts/translate_i18n.py --dry-run

# Offline completeness GATE -- no service, no writes, no network.  Fails loudly
# (non-zero) if any locale string is still untranslated.  Safe for CI / release.
translate-check: setup-venv
	@$(PYTHON) -c "import polib" $(NULL_REDIRECT) || $(PYTHON) -m pip install --quiet polib==1.2.0
	@$(PYTHON) scripts/translate_i18n.py --check

i18n-compile: setup-venv
	@$(PYTHON) -c "import polib" $(NULL_REDIRECT) || $(PYTHON) -m pip install --quiet polib==1.2.0
	@$(PYTHON) scripts/i18n_validate.py --compile

# Compile .mo from the committed .po BEFORE any package is built -- every
# installer payload bundles src/i18n/locales/, and .mo is gitignored (never
# committed).  Declared as an EXTRA prerequisite on each installer (Make merges
# prerequisites across rules; recipes live at their definitions), so one line
# protects every packaging path.  i18n-compile falls back to polib where msgfmt
# is absent (e.g. Windows MSI).
.PHONY: i18n-compile i18n-fix
installer installer-pkg installer-rpm-suse installer-deb installer-rpm installer-openbsd installer-freebsd installer-alpine installer-netbsd installer-msi-x64 installer-msi-arm64: i18n-compile

i18n-strip-fuzzy: setup-venv
	@$(PYTHON) scripts/i18n_validate.py --strip-fuzzy

# Format Python code
# Auto-fix-with-tripwire: black still runs (so ``make lint`` doubles as a
# fix-it command), but a pre-flight ``--check`` makes ``make lint`` FAIL if
# black actually reformatted anything -- so un-formatted code can't slip through
# locally and then get rejected by CI's ``black --check``.  Matches sysmanage.
format-python: setup-venv clean-whitespace
	@echo "Formatting Python code..."
ifeq ($(OS),Windows_NT)
	@$(PYTHON) -m black --check . >nul 2>&1 & if errorlevel 1 ( \
		$(PYTHON) -m black . & \
		echo. & \
		echo [FAIL] black reformatted files in your working tree. & \
		echo        The fix was applied locally -- commit it before pushing & \
		echo        ^(CI runs 'black --check' against committed code^). & \
		echo. & \
		exit /b 1 \
	) else ( \
		$(PYTHON) -m black . \
	)
else
	@$(PYTHON) -m black --check . >/dev/null 2>&1; \
	black_drift=$$?; \
	$(PYTHON) -m black .; \
	if [ "$$black_drift" != "0" ]; then \
		echo ""; \
		echo "[FAIL] black reformatted files in your working tree."; \
		echo "       The fix was applied locally -- commit it before pushing"; \
		echo "       (CI runs 'black --check' against committed code)."; \
		echo ""; \
		exit 1; \
	fi
endif
	@echo "[OK] Code formatting completed"

# Python tests
# No PYTHONWARNINGS mask here: warning policy lives in pytest.ini
# (filterwarnings = error + targeted ignores) so warnings fail the build
# instead of being silently swallowed.
test: setup-venv clean-whitespace
	@echo "=== Running Agent Tests ==="
ifeq ($(OS),Windows_NT)
	@$(PYTHON) -m pytest tests/ -v --tb=short -n auto --dist=loadfile --cov=main --cov=src/sysmanage_agent --cov=src/database --cov=src/i18n --cov=src/security --cov-report=term-missing --cov-report=html --cov-report=xml --cov-fail-under=75
else
	@$(PYTHON) -m pytest tests/ -v --tb=short -n auto --dist=loadfile --cov=main --cov=src/sysmanage_agent --cov=src/database --cov=src/i18n --cov=src/security --cov-report=term-missing --cov-report=html --cov-report=xml --cov-fail-under=75
endif
	@echo "[OK] Tests completed"

# Clean artifacts
clean:
	@echo "Cleaning test artifacts and cache..."
ifeq ($(OS),Windows_NT)
	@for /d /r . %%d in (__pycache__) do @if exist "%%d" rmdir /s /q "%%d" $(NULL_REDIRECT) || echo.
	@for /d /r . %%d in (.pytest_cache) do @if exist "%%d" rmdir /s /q "%%d" $(NULL_REDIRECT) || echo.
	@for /r . %%f in (*.pyc) do @if exist "%%f" del /q "%%f" $(NULL_REDIRECT) || echo.
	@if exist htmlcov rmdir /s /q htmlcov $(NULL_REDIRECT) || echo.
	@if exist .coverage del /q .coverage $(NULL_REDIRECT) || echo.
else
	@find . -type d -name "__pycache__" -exec rm -rf {} + $(NULL_REDIRECT) || true
	@find . -type d -name ".pytest_cache" -exec rm -rf {} + $(NULL_REDIRECT) || true
	@find . -name "*.pyc" -delete $(NULL_REDIRECT) || true
	@rm -rf htmlcov/ .coverage
endif
	@echo "[OK] Clean completed"

# Agent management targets with privilege level selection

# Default start target (unprivileged for security)
start: start-unprivileged

# Unprivileged start
start-unprivileged:
	@echo "Starting SysManage Agent (unprivileged mode)..."
ifeq ($(OS),Windows_NT)
	@powershell.exe -ExecutionPolicy Bypass -File scripts\start.ps1
else
	@./scripts/start.sh
endif

# Privileged start
start-privileged:
	@echo "Starting SysManage Agent (privileged mode)..."
ifeq ($(OS),Windows_NT)
	@powershell.exe -ExecutionPolicy Bypass -File scripts/start-privileged-background.ps1
else
	@./scripts/start-privileged.sh
endif

# Stop agent
stop:
	@echo "Stopping SysManage Agent..."
ifeq ($(OS),Windows_NT)
	@powershell -ExecutionPolicy Bypass -File ./scripts/stop.ps1
else
	@./scripts/stop.sh
endif

# Development helpers
check-syntax: setup-venv
	@echo "Checking Python syntax..."
	@$(PYTHON) -m py_compile main.py
	@echo "[OK] Syntax check passed"

# Run agent in development mode (with verbose output)
run-dev: setup-venv
	@echo "Starting agent in development mode..."
	@$(PYTHON) main.py

# Quick test (run specific test file)
# Coverage report
coverage: setup-venv clean-whitespace
	@echo "Generating coverage report..."
	@$(PYTHON) -m pytest tests/ --cov=main --cov-report=html --cov-report=term
	@echo "Coverage report generated in htmlcov/index.html"

# Model synchronization check
check-test-models: setup-venv
	@echo "Checking test model synchronization..."
	@$(PYTHON) scripts/check_test_models.py

# Security analysis targets

# Comprehensive security analysis (default)
security: security-full

# Show upgrade recommendations by checking outdated packages
security-upgrades: setup-venv
	@echo "=== Security Upgrade Recommendations ==="
	@echo "Current versions of security-critical packages:"
ifeq ($(OS),Windows_NT)
	@$(PYTHON) -m pip list | findstr /r "cryptography aiohttp black bandit websockets PyYAML SQLAlchemy alembic safety"
	@echo.
	@echo "Checking for outdated packages..."
	@$(PYTHON) -m pip list --outdated --format=columns $(NULL_REDIRECT) | findstr /r "cryptography aiohttp black bandit websockets PyYAML SQLAlchemy alembic safety" || echo "All security packages are up to date"
else
	@$(PYTHON) -m pip list | grep -E "(cryptography|aiohttp|black|bandit|websockets|PyYAML|SQLAlchemy|alembic|safety)"
	@echo ""
	@echo "Checking for outdated packages..."
	@$(PYTHON) -m pip list --outdated --format=columns $(NULL_REDIRECT) | grep -E "(cryptography|aiohttp|black|bandit|websockets|PyYAML|SQLAlchemy|alembic|safety)" || echo "All security packages are up to date"
endif
	@echo ""
	@echo "For detailed vulnerability info, check:"
	@echo "  https://platform.safetycli.com/codebases/sysmanage-agent/findings?branch=main"

# Comprehensive security analysis - all tools  
security-full: security-python security-secrets test-lucky13
	@echo "[OK] Comprehensive security analysis completed!"

# MITRE "Lucky 13" unforgivable vulnerabilities (Christey 2007) -- the same
# check CI runs as its own step.  See tests/lucky13/conftest.py.
test-lucky13: setup-venv
	@echo "=== MITRE Lucky 13 (Unforgivable Vulnerabilities) ==="
	@$(PYTHON) -m pytest tests/lucky13 -m lucky13 -v --tb=short -p no:cacheprovider

# The security regression suite (ROADMAP 28.7): one test per fixed security
# finding, kept forever, listed in tests/security_regression/findings/*.yaml
# (finding, date, tests).  CI runs these tests once, in the normal suite; the
# index gate (tests/security_regression/test_security_regression_index.py)
# fails when a listed test is deleted or renamed.  This runs the suite alone.
.PHONY: test-security-regression
test-security-regression: setup-venv
	@echo "=== Security regression suite ==="
	@$(PYTHON) -m pytest tests -m security_regression -q --tb=short -p no:cacheprovider

# ROADMAP 28.2: the fuzz tests (tests/fuzz) run in every `make test` and CI
# with a small, fixed example count; this runs them with the large random
# "fuzz" hypothesis profile.  FUZZ_EXAMPLES overrides the example count.
.PHONY: fuzz
fuzz: setup-venv
	@echo "=== Deep fuzz: message dispatcher and validators (hypothesis 'fuzz' profile) ==="
	@HYPOTHESIS_PROFILE=fuzz $(if $(FUZZ_EXAMPLES),FUZZ_EXAMPLES=$(FUZZ_EXAMPLES)) $(PYTHON) -m pytest tests/fuzz -q --tb=short -p no:cacheprovider -n auto

# Isolated venv for ``safety`` (requirements-safety.txt): safety 3.8.x requires
# filelock<4.0, which held .venv on a filelock with ~40 advisories.  The marker
# file rebuilds it only when requirements-safety.txt changes.
.safety-venv: requirements-safety.txt
ifeq ($(OS),Windows_NT)
	@echo Creating the safety tool venv ($(SAFETY_VENV))...
	@if not exist $(SAFETY_VENV) $(PYTHON_CMD) -m venv $(SAFETY_VENV)
	@$(SAFETY_PY) -m pip install --quiet --require-hashes -r requirements-lock-pip.txt
	@$(SAFETY_PY) -m pip install --quiet -r requirements-safety.txt
	@type nul > .safety-venv
else
	@echo "Creating the safety tool venv ($(SAFETY_VENV))..."
	@test -d $(SAFETY_VENV) || $(PYTHON_CMD) -m venv $(SAFETY_VENV)
	@$(SAFETY_PY) -m pip install --quiet --require-hashes -r requirements-lock-pip.txt >/dev/null 2>&1 || true
	@$(SAFETY_PY) -m pip install --quiet -r requirements-safety.txt
	@touch .safety-venv
endif

# Isolated venv for ``semgrep`` (requirements-semgrep.txt): semgrep pins
# mcp==1.29.0 and wcmatch~=8.3, both with open advisories.  Linux/macOS only
# (no BSD or Windows wheel); elsewhere the scan says it is skipped.  Rebuilds
# only when requirements-semgrep.txt changes.
.semgrep-venv: requirements-semgrep.txt
ifeq ($(OS),Windows_NT)
	@echo Semgrep has no Windows wheel - skipping its venv
	@type nul > .semgrep-venv
else
	@echo "Creating the semgrep tool venv ($(SEMGREP_VENV))..."
	@test -d $(SEMGREP_VENV) || $(PYTHON_CMD) -m venv $(SEMGREP_VENV)
	@$(SEMGREP_VENV)/bin/python -m pip install --quiet --require-hashes -r requirements-lock-pip.txt >/dev/null 2>&1 || true
	@$(SEMGREP_VENV)/bin/python -m pip install --quiet -r requirements-semgrep.txt \
		|| echo "Note: semgrep not available on this platform (BSD) - skipping"
	@touch .semgrep-venv
endif

# Python security analysis (Bandit + Semgrep + Safety + pip-audit)
security-python: setup-venv .safety-venv .semgrep-venv
	@echo "=== Python Security Analysis ==="
	@echo "Running Bandit static security analysis..."
ifeq ($(OS),Windows_NT)
	# Gate on Medium+High only.  The skips (B603/B607 among them: this agent's
	# core job is spawning subprocesses) and their reasons live in .bandit, read
	# here and by ci.yml alike; the scope is the same in both (ROADMAP 28.31).
	@$(PYTHON) -m bandit --ini .bandit -r main.py src/ scripts/ -f screen --severity-level medium
	@echo.
	@echo "Running Safety dependency vulnerability scan (its own venv)..."
	@$(SAFETY_PY) -m safety scan --output screen
	@echo.
	@echo "=== Current dependency versions (for upgrade reference) ==="
	@$(PYTHON) -m pip list | findstr /r "cryptography aiohttp black bandit websockets PyYAML SQLAlchemy alembic" || echo "Package list completed"
else
	# Gate on Medium+High only.  The skips (B603/B607 among them: this agent's
	# core job is spawning subprocesses) and their reasons live in .bandit, read
	# here and by ci.yml alike; the scope is the same in both (ROADMAP 28.31).
	@$(PYTHON) -m bandit --ini .bandit -r main.py src/ scripts/ -f screen --severity-level medium
	@echo ""
	@echo "Running Semgrep static analysis (its own venv)..."
	@# GATING whether or not SEMGREP_APP_TOKEN is set (ROADMAP 28.31: with a
	@# token this used to run only the advisory cloud scan, i.e. no gate).  The
	@# pack list, the file list and the PATH handling (the venv's bin first, so
	@# a pipx pysemgrep on PATH cannot answer) live in the synced script.
	@$(PYTHON) scripts/run_semgrep_packs.py --semgrep $(SEMGREP)
	@if [ -x $(SEMGREP) ] && [ -n "$$SEMGREP_APP_TOKEN" ]; then \
		echo "Adding Semgrep CI (Pro rules + supply chain) as advisory enrichment..."; \
		PATH="$(CURDIR)/$(SEMGREP_VENV)/bin:$$PATH" $(SEMGREP) ci || true; \
	fi
	@echo ""
	@echo "Running the backdoor Semgrep rules (.semgrep/backdoor.yml)..."
	@$(MAKE) lint-backdoor
	@echo ""
	@echo "Running Safety dependency vulnerability scan (its own venv)..."
	@$(SAFETY_PY) -m safety scan --output screen
	@echo ""
	@echo "=== Current dependency versions (for upgrade reference) ==="
	@$(PYTHON) -m pip list | grep -E "(cryptography|aiohttp|black|bandit|websockets|PyYAML|SQLAlchemy|alembic)" || echo "Package list completed"
endif
	@echo ""
	@echo "Running the dependency gate (requirements met + pip-audit of this environment)..."
	@$(PYTHON) scripts/check_python_deps.py --strict
	@echo "Running OSV-Scanner over the shipped lockfiles (gating; exceptions in osv-scanner.toml)..."
	@$(MAKE) --no-print-directory lint-osv-shipped
	@echo ""
	@echo "Note: Check Safety web UI at https://platform.safetycli.com/codebases/sysmanage-agent/findings?branch=main"
	@echo "      for specific version upgrade recommendations when vulnerabilities are found."
	@echo "[OK] Python security analysis completed"

# Secrets detection (basic pattern matching)
security-secrets:
	@echo "=== Secrets Detection ==="
	@echo "Scanning for potential secrets and credentials..."
	@echo "Checking for common secret patterns..."
ifeq ($(OS),Windows_NT)
	@findstr /r /s /i /v /f:"nul" "(password|secret|key|token)" *.py src\*.py tests\*.py scripts\*.py alembic\*.py $(NULL_REDIRECT) || echo "No obvious secrets found in patterns"
	@echo.
	@echo "Checking for hardcoded API keys..."
	@findstr /r /s /i "api.*key.*=" *.py src\*.py tests\*.py scripts\*.py alembic\*.py $(NULL_REDIRECT) || echo "No obvious API keys found"
	@echo.
	@echo "Checking for AWS credentials..."
	@findstr /r /s /i "AKIA" *.py src\*.py tests\*.py scripts\*.py alembic\*.py $(NULL_REDIRECT) || echo "No AWS credentials found"
else
	@grep -r -i --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="*.pyc" -E "(password|secret|key|token)\\s*[:=]\\s*['\"][^'\"\\\\s]{8,}" . || echo "No obvious secrets found in patterns"
	@echo ""
	@echo "Checking for hardcoded API keys..."
	@grep -r -i --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="*.pyc" -E "(api_?key|access_?token|auth_?token)\\s*[:=]\\s*['\"][A-Za-z0-9+/=]{20,}" . || echo "No obvious API keys found"
	@echo ""
	@echo "Checking for AWS credentials..."
	@grep -r -i --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="*.pyc" -E "(AKIA[0-9A-Z]{16}|aws_secret_access_key)" . || echo "No AWS credentials found"
endif
	@echo "[OK] Basic secrets detection completed"

# SonarQube/SonarCloud scan
sonarqube-scan: setup-venv
	@echo "=== SonarQube/SonarCloud Scan ==="
ifeq ($(OS),Windows_NT)
	@where sonar-scanner >nul 2>&1 || (echo "ERROR: sonar-scanner not found. Install from: https://docs.sonarqube.org/latest/analyzing-source-code/scanners/sonarscanner/" && exit 1)
	@if not exist sonar-project.properties (echo "ERROR: sonar-project.properties not found" && exit 1)
	@echo "Running SonarQube scanner..."
	@if defined SONAR_TOKEN ( \
		echo "Using SonarCloud with SONAR_TOKEN..." && \
		sonar-scanner -Dsonar.host.url=https://sonarcloud.io -Dsonar.token=%SONAR_TOKEN% \
	) else if defined SONAR_HOST_URL ( \
		echo "Using custom SonarQube server at %SONAR_HOST_URL%..." && \
		sonar-scanner -Dsonar.host.url=%SONAR_HOST_URL% \
	) else ( \
		echo "ERROR: Set SONAR_TOKEN for SonarCloud or SONAR_HOST_URL for local server" && \
		exit 1 \
	)
else
	@if ! command -v sonar-scanner >/dev/null 2>&1; then \
		echo "ERROR: sonar-scanner not found. Install with: make install-sonar-scanner"; \
		echo "Or download from: https://docs.sonarqube.org/latest/analyzing-source-code/scanners/sonarscanner/"; \
		exit 1; \
	fi
	@if [ ! -f sonar-project.properties ]; then \
		echo "ERROR: sonar-project.properties not found"; \
		exit 1; \
	fi
	@echo "Running SonarQube scanner..."
	@if [ -n "$$SONAR_TOKEN" ]; then \
		echo "Using SonarCloud with SONAR_TOKEN..."; \
		sonar-scanner -Dsonar.host.url=https://sonarcloud.io -Dsonar.token=$$SONAR_TOKEN; \
	elif [ -n "$$SONAR_HOST_URL" ]; then \
		echo "Using custom SonarQube server at $$SONAR_HOST_URL..."; \
		sonar-scanner -Dsonar.host.url=$$SONAR_HOST_URL; \
	elif curl -s --connect-timeout 2 http://localhost:9000/api/system/status >/dev/null 2>&1; then \
		echo "Found local SonarQube server at localhost:9000..."; \
		sonar-scanner -Dsonar.host.url=http://localhost:9000; \
	elif command -v docker >/dev/null 2>&1; then \
		echo "No SonarQube server found. Starting temporary Docker container..."; \
		docker run -d --name sonarqube-temp -p 9000:9000 sonarqube:lts-community || true; \
		echo "Waiting for SonarQube to start (this may take 1-2 minutes)..."; \
		for i in $$(seq 1 60); do \
			if curl -s --connect-timeout 2 http://localhost:9000/api/system/status 2>/dev/null | grep -q '"status":"UP"'; then \
				echo "SonarQube is ready!"; \
				break; \
			fi; \
			if [ $$i -eq 60 ]; then \
				echo "ERROR: SonarQube failed to start. Check: docker logs sonarqube-temp"; \
				exit 1; \
			fi; \
			sleep 2; \
		done; \
		sonar-scanner -Dsonar.host.url=http://localhost:9000; \
		echo "Note: SonarQube container 'sonarqube-temp' is still running."; \
		echo "Stop with: docker stop sonarqube-temp && docker rm sonarqube-temp"; \
	else \
		echo ""; \
		echo "ERROR: No SonarQube server available."; \
		echo ""; \
		echo "Options:"; \
		echo "  1. Use SonarCloud (recommended):"; \
		echo "     - Sign up at https://sonarcloud.io"; \
		echo "     - Import this project"; \
		echo "     - Generate a token and run: export SONAR_TOKEN=your_token"; \
		echo ""; \
		echo "  2. Start local SonarQube with Docker:"; \
		echo "     docker run -d --name sonarqube -p 9000:9000 sonarqube:lts-community"; \
		echo ""; \
		echo "  3. Install Docker to enable automatic local scanning"; \
		echo ""; \
		exit 1; \
	fi
endif
	@echo "[OK] SonarQube scan completed"

# Install SonarQube scanner (helper target)
install-sonar-scanner:
	@echo "=== Installing SonarQube Scanner ==="
ifeq ($(OS),Windows_NT)
	@echo "Please download SonarScanner for Windows from:"
	@echo "https://docs.sonarqube.org/latest/analyzing-source-code/scanners/sonarscanner/"
	@echo "And add it to your PATH"
else
	@case "$$(uname -s)" in \
		Linux) \
			if command -v apt-get >/dev/null 2>&1; then \
				echo "Installing via apt..."; \
				sudo apt-get update && sudo apt-get install -y unzip; \
			fi; \
			echo "Downloading SonarScanner..."; \
			curl -sSL -o /tmp/sonar-scanner.zip https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-5.0.1.3006-linux.zip; \
			unzip -o /tmp/sonar-scanner.zip -d /tmp/; \
			sudo mv /tmp/sonar-scanner-5.0.1.3006-linux /opt/sonar-scanner; \
			sudo ln -sf /opt/sonar-scanner/bin/sonar-scanner /usr/local/bin/sonar-scanner; \
			rm /tmp/sonar-scanner.zip; \
			;; \
		Darwin) \
			if command -v brew >/dev/null 2>&1; then \
				brew install sonar-scanner; \
			else \
				echo "Install Homebrew first, then run: brew install sonar-scanner"; \
				exit 1; \
			fi; \
			;; \
		*) \
			echo "Please install sonar-scanner manually from:"; \
			echo "https://docs.sonarqube.org/latest/analyzing-source-code/scanners/sonarscanner/"; \
			exit 1; \
			;; \
	esac
endif
	@echo "[OK] SonarScanner installed"

# Build installer package (auto-detects platform)
installer:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
ifeq ($(OS),Windows_NT)
	@echo "Windows detected - building MSI installer"
	@$(MAKE) installer-msi
else
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		echo "macOS detected - building PKG installer"; \
		$(MAKE) installer-pkg; \
	elif [ "$$(uname -s)" = "OpenBSD" ]; then \
		echo "OpenBSD detected - preparing port"; \
		$(MAKE) installer-openbsd; \
	elif [ "$$(uname -s)" = "FreeBSD" ]; then \
		echo "FreeBSD detected - building PKG package"; \
		$(MAKE) installer-freebsd; \
	elif [ "$$(uname -s)" = "NetBSD" ]; then \
		echo "NetBSD detected - building TGZ package"; \
		$(MAKE) installer-netbsd; \
	elif [ -f /etc/os-release ]; then \
		. /etc/os-release; \
		if [ "$$ID" = "opensuse-leap" ] || [ "$$ID" = "opensuse-tumbleweed" ] || [ "$$ID" = "sles" ]; then \
			echo "openSUSE/SLES system detected - building RPM package"; \
			$(MAKE) installer-rpm-suse; \
		elif [ -f /etc/redhat-release ]; then \
			echo "Red Hat-based system detected - building RPM package"; \
			$(MAKE) installer-rpm; \
		elif [ -f /etc/debian_version ] || [ -f /etc/lsb-release ]; then \
			echo "Debian-based system detected - building DEB package"; \
			$(MAKE) installer-deb; \
		else \
			echo "ERROR: Unsupported platform for package building"; \
			echo "Detected OS: $$ID"; \
			exit 1; \
		fi; \
	elif [ -f /etc/redhat-release ]; then \
		echo "Red Hat-based system detected - building RPM package"; \
		$(MAKE) installer-rpm; \
	elif [ -f /etc/debian_version ] || [ -f /etc/lsb-release ]; then \
		echo "Debian-based system detected - building DEB package"; \
		$(MAKE) installer-deb; \
	else \
		echo "ERROR: Unsupported platform for package building"; \
		echo "Detected OS: $$(uname -s)"; \
		exit 1; \
	fi
endif

# Build macOS .pkg installer package
installer-pkg:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@echo "=== Building macOS .pkg Package ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v pkgbuild >/dev/null 2>&1 || { \
		echo "ERROR: pkgbuild not found."; \
		echo "Install with: xcode-select --install"; \
		exit 1; \
	}
	@command -v productbuild >/dev/null 2>&1 || { \
		echo "ERROR: productbuild not found."; \
		echo "Install with: xcode-select --install"; \
		exit 1; \
	}
	@echo "✓ Build tools available"
	@echo ""; \
	echo "Determining version..."; \
	set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Building version: $$VERSION"; \
		fi; \
	fi; \
	echo ""; \
	echo "Creating build directory..."; \
	CURRENT_DIR=$$(pwd); \
	BUILD_TEMP="$$CURRENT_DIR/installer/dist/build-temp"; \
	BUILD_DIR="$$BUILD_TEMP/sysmanage-agent-$$VERSION"; \
	OUTPUT_DIR="$$CURRENT_DIR/installer/dist"; \
	PAYLOAD_DIR="$$BUILD_TEMP/payload"; \
	SCRIPTS_DIR="$$BUILD_TEMP/scripts"; \
	mkdir -p "$$OUTPUT_DIR"; \
	rm -rf "$$BUILD_TEMP"; \
	mkdir -p "$$BUILD_DIR"; \
	mkdir -p "$$PAYLOAD_DIR"; \
	mkdir -p "$$SCRIPTS_DIR"; \
	echo "✓ Build directories created"; \
	echo ""; \
	echo "Copying source files..."; \
	rsync -a --exclude='htmlcov' --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' src/ "$$BUILD_DIR/src/"; \
	cp main.py "$$BUILD_DIR/"; \
	cp alembic.ini "$$BUILD_DIR/"; \
	cp requirements-prod.txt "$$BUILD_DIR/"; \
	cp requirements-lock.txt requirements-lock-pip.txt "$$BUILD_DIR/"; \
	mkdir -p "$$BUILD_DIR/scripts"; \
	cp scripts/requirements_lock.py scripts/airgap_wheels.py "$$BUILD_DIR/scripts/"; \
	cp installer/macos-python/install-python-macos.sh "$$BUILD_DIR/"; \
	cp README.md "$$BUILD_DIR/" 2>/dev/null || touch "$$BUILD_DIR/README.md"; \
	echo "✓ Application source copied (excluding test artifacts)"; \
	echo ""; \
	echo "Creating package payload structure..."; \
	mkdir -p "$$PAYLOAD_DIR/opt/sysmanage-agent"; \
	mkdir -p "$$PAYLOAD_DIR/Library/LaunchDaemons"; \
	cp -r "$$BUILD_DIR"/* "$$PAYLOAD_DIR/opt/sysmanage-agent/"; \
	mkdir -p "$$PAYLOAD_DIR/usr/local/sbin" "$$PAYLOAD_DIR/private/etc"; \
	install -m 0755 installer/common/agent-helper "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper"; \
	install -m 0644 installer/common/agent-helper-crypto "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-crypto"; \
	install -m 0644 installer/common/agent-helper-repos "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-repos"; \
	install -m 0644 installer/common/agent-helper-files "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-files"; \
	install -m 0644 installer/common/agent-helper-plan "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-plan"; \
	install -m 0644 installer/common/agent-helper-run "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-run"; \
	install -m 0644 installer/common/agent-helper-ops "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-ops"; \
	install -m 0644 installer/common/agent-helper-backup "$$PAYLOAD_DIR/usr/local/sbin/sysmanage-agent-helper-backup"; \
	install -m 0644 installer/common/agent-helper.json "$$PAYLOAD_DIR/private/etc/sysmanage-agent-helper.json"; \
	echo "✓ Payload structure created"; \
	: "The pinned Python of both architectures, in the payload (ROADMAP 28.17):"; \
	: "signed below with the Developer ID as org.sysmanage.agent.python, it is the"; \
	: "program Full Disk Access is granted to, the same across upgrades.  The"; \
	: "postinstall moves this Mac's one to /opt/sysmanage-agent/python."; \
	/bin/sh installer/macos-python/install-python-macos.sh --stage "$$PAYLOAD_DIR/opt/sysmanage-agent/python-dist" || exit 1; \
	echo ""; \
	echo "Creating LaunchDaemon plist..."; \
	{ printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0">' \
		'<dict>' \
		'	<key>Label</key>' \
		'	<string>com.sysmanage.agent</string>' \
		'	<key>ProgramArguments</key>' \
		'	<array>' \
		'		<string>/opt/sysmanage-agent/venv/bin/python3</string>' \
		'		<string>/opt/sysmanage-agent/main.py</string>' \
		'	</array>' \
		'	<key>WorkingDirectory</key>' \
		'	<string>/opt/sysmanage-agent</string>' \
		'	<key>RunAtLoad</key>' \
		'	<true/>' \
		'	<key>KeepAlive</key>' \
		'	<true/>' \
		'	<key>StandardOutPath</key>' \
		'	<string>/var/log/sysmanage-agent.log</string>' \
		'	<key>StandardErrorPath</key>' \
		'	<string>/var/log/sysmanage-agent-error.log</string>' \
		'	<key>EnvironmentVariables</key>' \
		'	<dict>' \
		'		<key>PATH</key>' \
		'		<string>/opt/sysmanage-agent/venv/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin</string>' \
		'		<key>HOME</key>' \
		'		<string>/var/root</string>' \
		'	</dict>' \
		'</dict>' \
		'</plist>'; \
	} > "$$PAYLOAD_DIR/Library/LaunchDaemons/com.sysmanage.agent.plist"; \
	echo "✓ LaunchDaemon plist created"; \
	echo ""; \
	echo "Creating postinstall script..."; \
	{ printf '%s\n' \
		'#!/bin/bash' \
		'set -e' \
		'' \
		'# Log file for debugging' \
		'LOGFILE="/tmp/sysmanage-agent-install.log"' \
		'exec > >(tee -a "$$LOGFILE") 2>&1' \
		'' \
		'echo "=== SysManage Agent Installation ===" ' \
		'echo "Date: $$(date)"' \
		'echo "Architecture: $$(uname -m)"' \
		'echo "System Python: $$(python3 --version 2>&1)"' \
		'' \
		'echo "Setting up sysmanage-agent..."' \
		'' \
		'cd /opt/sysmanage-agent' \
		'' \
		'# Remove old venv to ensure clean installation with correct architecture' \
		'if [ -d "venv" ]; then' \
		'	echo "Removing old virtual environment..."' \
		'	rm -rf venv' \
		'fi' \
		'' \
		'echo "Creating virtual environment..."' \
		'# On Apple Silicon, force ARM64 architecture for venv and pip' \
		'# Use sysctl to detect actual hardware, not uname which may report x86_64 under Rosetta' \
		'ACTUAL_ARCH=$$(sysctl -n machdep.cpu.brand_string | grep -q "Apple" && echo "arm64" || uname -m)' \
		'echo "Detected architecture: $$ACTUAL_ARCH"' \
		'# The agent needs Python 3.11+ linked to OpenSSL 3.5+ or LibreSSL 4.3+' \
		'# (security fixes; post-quantum key exchange).  The package carries the' \
		'# pinned Python, signed with the Developer ID (org.sysmanage.agent.python);' \
		'# the helper moves the one for this Mac to /opt/sysmanage-agent/python, prints' \
		'# the interpreter to use (a Full Disk Access grant names it).' \
		'if [ "$$ACTUAL_ARCH" = "arm64" ]; then' \
		'	AGENT_PY=$$(arch -arm64 /bin/sh ./install-python-macos.sh)' \
		'else' \
		'	AGENT_PY=$$(/bin/sh ./install-python-macos.sh)' \
		'fi' \
		'echo "Building the agent with: $$AGENT_PY"' \
		'# The root helper runs on the same root-owned Python (-I: isolated).' \
		'sed -i.bak "1s|.*|#!$$AGENT_PY -IS|" /usr/local/sbin/sysmanage-agent-helper && rm -f /usr/local/sbin/sysmanage-agent-helper.bak' \
		'# Intel Macs: bcrypt and cryptography publish no x86_64 macOS wheel at' \
		'# the locked versions, so pip builds them from their (hash-checked)' \
		'# source, and their build tools come from the index (offline, the air-gap' \
		'# media carries x86_64 wheels SysManage built for them: see below).' \
		'NO_INDEX="--no-index"' \
		'RUN=""' \
		'if [ "$$ACTUAL_ARCH" = "arm64" ]; then' \
		'	echo "Apple Silicon detected - forcing ARM64 architecture"' \
		'	echo "Creating ARM64 virtual environment with system Python..."' \
		'	export ARCHFLAGS="-arch arm64"' \
		'	export _PYTHON_HOST_PLATFORM="macosx-11.0-arm64"' \
		'	RUN="arch -arm64"' \
		'else' \
		'	echo "Intel architecture detected"' \
		'	NO_INDEX=""' \
		'fi' \
		'# The air-gap media wheel set for this processor (their install.sh puts' \
		'# it here, beside the pinned Python): used instead of PyPI, every file' \
		'# still held to both digests below.' \
		'SOURCE=""' \
		'if [ -d /opt/sysmanage-agent/installer/wheels ]; then' \
		'	echo "Installing the Python dependencies from /opt/sysmanage-agent/installer/wheels (offline)"' \
		'	SOURCE="--no-index --find-links /opt/sysmanage-agent/installer/wheels"' \
		'	NO_INDEX="--no-index"' \
		'fi' \
		'$$RUN "$$AGENT_PY" -m venv venv' \
		'# Hash-pinned (ROADMAP 28.28): pip from requirements-lock-pip.txt, then' \
		'# exactly the files of requirements-lock.txt, PyPI SHA-256 checked by pip' \
		'# on download and our SHA-512 by requirements_lock.py verify, installed' \
		'# from that folder alone, as the Linux packages do.' \
		'echo "Installing Python dependencies..."' \
		'$$RUN ./venv/bin/python -m pip install --quiet --require-hashes $$SOURCE -r requirements-lock-pip.txt' \
		'# Intel Macs: the media carries the x86_64 wheels SysManage built where' \
		'# PyPI has none (installer/macos-wheels/build.sh), with their published' \
		'# digests; they are added to the lock, for its own projects and versions only.' \
		'LOCK=requirements-lock.txt' \
		'SELFBUILT=/opt/sysmanage-agent/installer/wheels/requirements-lock-selfbuilt.txt' \
		'if [ -n "$$SOURCE" ] && [ -f "$$SELFBUILT" ]; then' \
		'	echo "Adding the digests of the wheels SysManage built for this processor"' \
		'	LOCK=$$(mktemp /var/tmp/sysmanage-agent-lock.XXXXXX)' \
		'	$$RUN ./venv/bin/python -I scripts/airgap_wheels.py extend requirements-lock.txt "$$SELFBUILT" "$$LOCK"' \
		'fi' \
		'PINNED=$$(mktemp -d /var/tmp/sysmanage-agent-wheels.XXXXXX)' \
		'$$RUN ./venv/bin/python -m pip download --quiet --require-hashes $$SOURCE -d "$$PINNED" -r "$$LOCK"' \
		'$$RUN ./venv/bin/python -I scripts/requirements_lock.py verify "$$PINNED" "$$LOCK"' \
		'$$RUN ./venv/bin/python -m pip install --quiet --require-hashes $$NO_INDEX --find-links "$$PINNED" -r "$$LOCK"' \
		'rm -rf "$$PINNED"' \
		'[ "$$LOCK" = requirements-lock.txt ] || rm -f "$$LOCK"' \
		'echo "Dependency installation complete"' \
		'' \
		'if [ ! -f "/etc/sysmanage-agent.yaml" ]; then' \
		'	echo "Creating example configuration..."' \
		'	cat > /etc/sysmanage-agent.yaml.example <<'\''CONFIG_EOF'\''' \
		'# SysManage Agent Configuration' \
		'# Customize for your environment' \
		'' \
		'# Server connection settings' \
		'server:' \
		'  # WebSocket URL of the SysManage server' \
		'  url: "wss://sysmanage.example.com:8443"' \
		'' \
		'  # Authentication token (obtain from SysManage server)' \
		'  token: "YOUR_AGENT_TOKEN_HERE"' \
		'' \
		'  # Reconnect settings' \
		'  reconnect_interval: 30  # seconds' \
		'  max_reconnect_attempts: 0  # 0 = unlimited' \
		'' \
		'# Database settings' \
		'database:' \
		'  # Path to SQLite database file' \
		'  path: "/var/lib/sysmanage-agent/agent.db"' \
		'' \
		'# Logging settings' \
		'logging:' \
		'  # Log level: DEBUG, INFO, WARNING, ERROR, CRITICAL' \
		'  level: "INFO"' \
		'' \
		'  # Log file path' \
		'  file: "/var/log/sysmanage-agent/agent.log"' \
		'' \
		'  # Maximum log file size (in bytes)' \
		'  max_size: 10485760  # 10MB' \
		'' \
		'  # Number of backup log files to keep' \
		'  backup_count: 5' \
		'' \
		'# Security settings' \
		'security:' \
		'  verify_ssl: true' \
		'' \
		'# Feature flags' \
		'features:' \
		'  auto_update: false' \
		'  firewall_management: true' \
		'  certificate_management: true' \
		'  script_execution: true' \
		'CONFIG_EOF' \
		'	echo "⚠️  Please configure /etc/sysmanage-agent.yaml before starting the service"' \
		'fi' \
		'' \
		'# The agent runs as root here: its database, logs, key directory and' \
		'# configuration are root'\''s alone (no other local user may read the' \
		'# database or keys, or change what this host accepts: command_policy).' \
		'mkdir -p /var/lib/sysmanage-agent' \
		'chmod 700 /var/lib/sysmanage-agent' \
		'' \
		'mkdir -p /var/log/sysmanage-agent' \
		'chmod 750 /var/log/sysmanage-agent' \
		'' \
		'if [ -d /etc/sysmanage-agent ]; then chown root:wheel /etc/sysmanage-agent; chmod 700 /etc/sysmanage-agent; fi' \
		'if [ -f /etc/sysmanage-agent.yaml ]; then chown root:wheel /etc/sysmanage-agent.yaml; chmod 600 /etc/sysmanage-agent.yaml; fi' \
		'' \
		'echo "Loading LaunchDaemon..."' \
		'launchctl load /Library/LaunchDaemons/com.sysmanage.agent.plist 2>/dev/null || true' \
		'' \
		'echo "✓ sysmanage-agent installation complete"' \
		'echo ""' \
		'echo "To start the service:"' \
		'echo "  sudo launchctl start com.sysmanage.agent"' \
		'echo ""' \
		'echo "To stop the service:"' \
		'echo "  sudo launchctl stop com.sysmanage.agent"' \
		'' \
		'exit 0'; \
	} > "$$SCRIPTS_DIR/postinstall"; \
	chmod +x "$$SCRIPTS_DIR/postinstall"; \
	echo "✓ Postinstall script created"; \
	echo ""; \
	echo "Creating preinstall script..."; \
	{ printf '%s\n' \
		'#!/bin/bash' \
		'' \
		'if launchctl list | grep -q com.sysmanage.agent; then' \
		'	echo "Stopping sysmanage-agent service..."' \
		'	launchctl unload /Library/LaunchDaemons/com.sysmanage.agent.plist 2>/dev/null || true' \
		'fi' \
		'' \
		'exit 0'; \
	} > "$$SCRIPTS_DIR/preinstall"; \
	chmod +x "$$SCRIPTS_DIR/preinstall"; \
	echo "✓ Preinstall script created"; \
	echo ""; \
	: "Every Mach-O in the payload, codesigned inside-out with the Developer ID when"; \
	: "MACOS_CODESIGN_IDENTITY is set (the release job); otherwise only listed."; \
	bash scripts/macos-sign.sh payload "$$PAYLOAD_DIR" || exit 1; \
	echo "Building component package..."; \
	pkgbuild --root "$$PAYLOAD_DIR" \
		--scripts "$$SCRIPTS_DIR" \
		--identifier com.sysmanage.agent \
		--version "$$VERSION" \
		--install-location / \
		"$$BUILD_TEMP/sysmanage-agent-component.pkg"; \
	echo "✓ Component package created"; \
	echo ""; \
	echo "Creating distribution XML..."; \
	{ printf '%s\n' \
		'<?xml version="1.0" encoding="utf-8"?>' \
		'<installer-gui-script minSpecVersion="1">' \
		'	<title>SysManage Agent</title>' \
		'	<organization>com.sysmanage</organization>' \
		'	<domains enable_localSystem="true"/>' \
		'	<!-- Native on Apple silicon: without hostArchitectures, Installer runs the scripts under Rosetta and asks for it where it is missing (an air-gapped Mac cannot download it). -->' \
		'	<options customize="never" require-scripts="true" rootVolumeOnly="true" hostArchitectures="arm64,x86_64" />' \
		'	<choices-outline>' \
		'		<line choice="default">' \
		'			<line choice="com.sysmanage.agent"/>' \
		'		</line>' \
		'	</choices-outline>' \
		'	<choice id="default"/>' \
		'	<choice id="com.sysmanage.agent" visible="false">' \
		'		<pkg-ref id="com.sysmanage.agent"/>' \
		'	</choice>' \
		'	<pkg-ref id="com.sysmanage.agent" onConclusion="none">sysmanage-agent-component.pkg</pkg-ref>' \
		'</installer-gui-script>'; \
	} > "$$BUILD_TEMP/distribution.xml"; \
	echo "✓ Distribution XML created"; \
	echo ""; \
	echo "Building final installer package..."; \
	productbuild --distribution "$$BUILD_TEMP/distribution.xml" \
		--package-path "$$BUILD_TEMP" \
		"$$OUTPUT_DIR/sysmanage-agent-$$VERSION-macos.pkg"; \
	echo "✓ Final package created"; \
	echo ""; \
	echo "Package built successfully!"; \
	echo "Location: $$OUTPUT_DIR/sysmanage-agent-$$VERSION-macos.pkg"; \
	echo ""; \
	echo "To install:"; \
	echo "  sudo installer -pkg $$OUTPUT_DIR/sysmanage-agent-$$VERSION-macos.pkg -target /"; \
	echo ""; \
	ls -lh "$$OUTPUT_DIR/sysmanage-agent-$$VERSION-macos.pkg"

# Build openSUSE/SLES installer package
installer-rpm-suse:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@echo "=== Building openSUSE/SLES .rpm Package ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v rpmbuild >/dev/null 2>&1 || { \
		echo "ERROR: rpmbuild not found."; \
		echo "Install with: sudo zypper install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
		echo "Or run: make install-dev-rpm-suse"; \
		exit 1; \
	}
	@echo "✓ Build tools available"
	@echo ""; \
	echo "Determining version..."; \
	set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Building version: $$VERSION"; \
		fi; \
	fi; \
	echo ""; \
	echo "Setting up RPM build tree..."; \
	CURRENT_DIR=$$(pwd); \
	BUILD_TEMP="$$CURRENT_DIR/installer/dist/rpmbuild"; \
	OUTPUT_DIR="$$CURRENT_DIR/installer/dist"; \
	mkdir -p "$$OUTPUT_DIR"; \
	rm -rf "$$BUILD_TEMP"; \
	mkdir -p "$$BUILD_TEMP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}; \
	echo "✓ RPM build tree created"; \
	echo ""; \
	echo "Creating source tarball..."; \
	TAR_NAME="sysmanage-agent-$$VERSION"; \
	TAR_DIR="$$BUILD_TEMP/SOURCES/$$TAR_NAME"; \
	mkdir -p "$$TAR_DIR"; \
	rsync -a --exclude='htmlcov' --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' src/ "$$TAR_DIR/src/"; \
	cp main.py "$$TAR_DIR/"; \
	cp alembic.ini "$$TAR_DIR/"; \
	cp requirements-prod.txt "$$TAR_DIR/"; \
	cp requirements-lock.txt requirements-lock-pip.txt "$$TAR_DIR/"; \
	cp README.md "$$TAR_DIR/" 2>/dev/null || touch "$$TAR_DIR/README.md"; \
	cp LICENSE "$$TAR_DIR/" 2>/dev/null || touch "$$TAR_DIR/LICENSE"; \
	mkdir -p "$$TAR_DIR/installer/opensuse"; \
	cp installer/opensuse/*.service "$$TAR_DIR/installer/opensuse/"; \
	mkdir -p "$$TAR_DIR/installer/common"; \
	cp "installer/common/ensure-venv.sh" "$$TAR_DIR/installer/common/"; \
	cp installer/opensuse/*.sudoers "$$TAR_DIR/installer/opensuse/"; \
	cp installer/opensuse/*.example "$$TAR_DIR/installer/opensuse/"; \
	cd "$$BUILD_TEMP/SOURCES" && tar czf "sysmanage-agent-$$VERSION.tar.gz" "$$TAR_NAME/"; \
	rm -rf "$$TAR_DIR"; \
	echo "✓ Source tarball created"; \
	echo ""; \
	echo "Updating spec file with version..."; \
	cp "$$CURRENT_DIR/installer/opensuse/sysmanage-agent.spec" "$$BUILD_TEMP/SPECS/"; \
	DATE=$$(date "+%a %b %d %Y"); \
	sed -i "s/^Version:.*/Version:        $$VERSION/" "$$BUILD_TEMP/SPECS/sysmanage-agent.spec"; \
	sed -i "s/^\\* Mon Oct 14 2024/\\* $$DATE/" "$$BUILD_TEMP/SPECS/sysmanage-agent.spec"; \
	echo "✓ Spec file updated to version $$VERSION"; \
	echo ""; \
	echo "Building RPM package..."; \
	cd "$$BUILD_TEMP" && rpmbuild --define "_topdir $$BUILD_TEMP" --define "_rpmformat 4" -bb SPECS/sysmanage-agent.spec 2>&1 | tee build.log; \
	BUILD_STATUS=$$?; \
	if [ $$BUILD_STATUS -eq 0 ]; then \
		echo ""; \
		echo "✓ Package built successfully!"; \
		echo ""; \
		echo "Moving package to output directory..."; \
		RPM_FILE=$$(find "$$BUILD_TEMP/RPMS" -name "sysmanage-agent-$$VERSION-*.rpm" | head -1); \
		if [ -n "$$RPM_FILE" ]; then \
			cp "$$RPM_FILE" "$$OUTPUT_DIR/"; \
			RPM_BASENAME=$$(basename "$$RPM_FILE"); \
			echo "✓ Package moved to $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "Signing RPM package with GPG..."; \
			if gpg --list-keys E033E691377F0AE3 >/dev/null 2>&1; then \
				if [ -n "$$GPG_PASSPHRASE" ]; then \
					echo "Using GPG passphrase from environment variable"; \
					echo "$$GPG_PASSPHRASE" > /tmp/.rpm-gpg-pass-$$$$; \
					chmod 600 /tmp/.rpm-gpg-pass-$$$$; \
					rpmsign --addsign $$(rpmsign --help 2>&1 | grep -q -- --rpmv4 && echo --rpmv4) --define "_gpg_name E033E691377F0AE3" --define "__gpg /usr/bin/gpg" --define "_gpg_sign_cmd_extra_args --batch --passphrase-file /tmp/.rpm-gpg-pass-$$$$ --no-secmem-warning" "$$OUTPUT_DIR/$$RPM_BASENAME" 2>&1 && \
					{ rm -f /tmp/.rpm-gpg-pass-$$$$; echo "✓ Package signed successfully"; } || \
					{ rm -f /tmp/.rpm-gpg-pass-$$$$; echo "ERROR: Failed to sign package"; exit 1; }; \
				elif [ -f "$$CURRENT_DIR/.gpg-passphrase" ]; then \
					echo "Using GPG passphrase from .gpg-passphrase file"; \
					rpmsign --addsign $$(rpmsign --help 2>&1 | grep -q -- --rpmv4 && echo --rpmv4) --define "_gpg_name E033E691377F0AE3" --define "__gpg /usr/bin/gpg" --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $$CURRENT_DIR/.gpg-passphrase --no-secmem-warning" "$$OUTPUT_DIR/$$RPM_BASENAME" 2>&1 && \
					echo "✓ Package signed successfully" || \
					{ echo "ERROR: Failed to sign package"; exit 1; }; \
				else \
					echo ""; \
					echo "ERROR: GPG passphrase not found!"; \
					echo ""; \
					echo "Package signing is required. Please provide your GPG passphrase using one of:"; \
					echo ""; \
					echo "  Option 1: Create .gpg-passphrase file (recommended for local builds):"; \
					echo "    echo 'your-passphrase' > .gpg-passphrase"; \
					echo "    chmod 600 .gpg-passphrase"; \
					echo ""; \
					echo "  Option 2: Set GPG_PASSPHRASE environment variable (for CI/CD):"; \
					echo "    export GPG_PASSPHRASE='your-passphrase'"; \
					echo ""; \
					exit 1; \
				fi; \
			else \
				echo "ERROR: GPG key E033E691377F0AE3 not found!"; \
				echo "Run: gpg --list-keys to verify your key is available"; \
				exit 1; \
			fi; \
			echo ""; \
			echo "Cleaning up temporary build files..."; \
			rm -rf "$$BUILD_TEMP"; \
			echo "✓ Temporary files cleaned"; \
			echo ""; \
			echo "==================================="; \
			echo "Build Complete!"; \
			echo "==================================="; \
			echo ""; \
			echo "Package: $$OUTPUT_DIR/$$RPM_BASENAME"; \
			ls -lh "$$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "Install with:"; \
			echo "  sudo zypper install $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo "  or"; \
			echo "  sudo rpm -ivh $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "Check package contents:"; \
			echo "  rpm -qlp $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "View package info:"; \
			echo "  rpm -qip $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
		else \
			echo "ERROR: Built RPM not found!"; \
			exit 1; \
		fi; \
	else \
		echo ""; \
		echo "✗ Build failed! Check build.log for details:"; \
		echo "  cat $$BUILD_TEMP/build.log"; \
		exit 1; \
	fi

# Build Ubuntu/Debian installer package
installer-deb:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@echo "=== Building Ubuntu/Debian .deb Package ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v dpkg-buildpackage >/dev/null 2>&1 || { \
		echo "ERROR: dpkg-buildpackage not found."; \
		echo "Install with: sudo apt-get install -y debhelper dh-python python3-all build-essential devscripts lintian"; \
		exit 1; \
	}
	@echo "✓ Build tools available"
	@echo ""; \
	echo "Determining version..."; \
	set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Building version: $$VERSION"; \
		fi; \
	fi; \
	echo ""; \
	echo "Staging the source as the release workflow does..."; \
	CURRENT_DIR=$$(pwd); \
	BUILD_TEMP="$$CURRENT_DIR/installer/dist/build-temp"; \
	BUILD_DIR="$$BUILD_TEMP/sysmanage-agent-$$VERSION"; \
	OUTPUT_DIR="$$CURRENT_DIR/installer/dist"; \
	mkdir -p "$$OUTPUT_DIR"; \
	rm -rf "$$BUILD_TEMP"; \
	mkdir -p "$$BUILD_TEMP"; \
	$(MAKE) --no-print-directory sbom; \
	PIP="$(LOCAL_PIP)" PYTHON="$(PYTHON_CMD)" sh scripts/vendor-wheels.sh deb "$$BUILD_TEMP/vendor" "$$(uname -m)"; \
	VENDOR="$$BUILD_TEMP/vendor" sh scripts/stage-deb-source.sh "$$VERSION" "$$BUILD_DIR"; \
	DATE=$$(date -R); \
	sed -i "s/(0\.1\.0)/($$VERSION)/g" "$$BUILD_DIR/debian/changelog"; \
	sed -i "s/Mon, 14 Oct 2025 00:00:00 -0400/$$DATE/g" "$$BUILD_DIR/debian/changelog"; \
	echo "✓ Staged in $$BUILD_DIR (changelog $$VERSION)"; \
	echo ""; \
	echo "Building package (SYSMANAGE_AGENT_PYTHON=install, as released)..."; \
	if (cd "$$BUILD_DIR" && SYSMANAGE_AGENT_PYTHON=install dpkg-buildpackage -us -uc -b > build.log 2>&1); then \
		BUILD_STATUS=0; \
	else \
		BUILD_STATUS=1; \
		tail -40 "$$BUILD_DIR/build.log"; \
	fi; \
	DEB_ARCH=$$(dpkg --print-architecture); \
	DEB_FILE="$$OUTPUT_DIR/sysmanage-agent_$${VERSION}_$${DEB_ARCH}.deb"; \
	if [ $$BUILD_STATUS -eq 0 ]; then \
		echo ""; \
		echo "✓ Package built successfully!"; \
		echo ""; \
		echo "Moving package and metadata to output directory..."; \
		mv "$$BUILD_TEMP/sysmanage-agent_$${VERSION}_$${DEB_ARCH}.deb" "$$DEB_FILE"; \
		mv "$$BUILD_TEMP/sysmanage-agent_$${VERSION}_$${DEB_ARCH}.buildinfo" "$$OUTPUT_DIR/" 2>/dev/null || true; \
		mv "$$BUILD_TEMP/sysmanage-agent_$${VERSION}_$${DEB_ARCH}.changes" "$$OUTPUT_DIR/" 2>/dev/null || true; \
		echo "✓ Package and metadata moved to $$OUTPUT_DIR"; \
		echo ""; \
		echo "Running lintian quality checks..."; \
		cd "$$OUTPUT_DIR" && lintian "$$DEB_FILE" 2>&1 || true; \
		echo ""; \
		echo "Signing DEB package with GPG..."; \
		if [ -n "$$SKIP_SIGN" ]; then \
			echo "[INFO] SKIP_SIGN is set: the package is left unsigned"; \
		elif gpg --list-keys E033E691377F0AE3 >/dev/null 2>&1; then \
			if [ -n "$$GPG_PASSPHRASE" ] || [ -f "$$CURRENT_DIR/.gpg-passphrase" ]; then \
				if command -v debsigs >/dev/null 2>&1; then \
					if [ -n "$$GPG_PASSPHRASE" ]; then \
						echo "Using GPG passphrase from environment variable"; \
						echo "$$GPG_PASSPHRASE" | debsigs --sign=origin -k E033E691377F0AE3 "$$DEB_FILE" && \
						echo "✓ Package signed successfully with debsigs" || \
						{ echo "ERROR: Failed to sign package with debsigs"; exit 1; }; \
					else \
						echo "Using GPG passphrase from .gpg-passphrase file"; \
						cat "$$CURRENT_DIR/.gpg-passphrase" | debsigs --sign=origin -k E033E691377F0AE3 "$$DEB_FILE" && \
						echo "✓ Package signed successfully with debsigs" || \
						{ echo "ERROR: Failed to sign package with debsigs"; exit 1; }; \
					fi; \
				else \
					echo "[INFO] debsigs not installed - creating detached signature"; \
					if [ -n "$$GPG_PASSPHRASE" ]; then \
						echo "$$GPG_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 --default-key E033E691377F0AE3 --armor --detach-sign "$$DEB_FILE" && \
						echo "✓ Package signature created: $$DEB_FILE.asc" || \
						{ echo "ERROR: Failed to create signature"; exit 1; }; \
					else \
						cat "$$CURRENT_DIR/.gpg-passphrase" | gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 --default-key E033E691377F0AE3 --armor --detach-sign "$$DEB_FILE" && \
						echo "✓ Package signature created: $$DEB_FILE.asc" || \
						{ echo "ERROR: Failed to create signature"; exit 1; }; \
					fi; \
				fi; \
			else \
				echo ""; \
				echo "ERROR: GPG passphrase not found!"; \
				echo ""; \
				echo "Package signing is required. Please provide your GPG passphrase using one of:"; \
				echo ""; \
				echo "  Option 1: Create .gpg-passphrase file (recommended for local builds):"; \
				echo "    echo 'your-passphrase' > .gpg-passphrase"; \
				echo "    chmod 600 .gpg-passphrase"; \
				echo ""; \
				echo "  Option 2: Set GPG_PASSPHRASE environment variable (for CI/CD):"; \
				echo "    export GPG_PASSPHRASE='your-passphrase'"; \
				echo ""; \
				exit 1; \
			fi; \
		else \
			echo "ERROR: GPG key E033E691377F0AE3 not found!"; \
			echo "Run: gpg --list-keys to verify your key is available"; \
			exit 1; \
		fi; \
		echo ""; \
		echo "Cleaning up temporary build files..."; \
		rm -rf "$$BUILD_TEMP"; \
		echo "✓ Temporary files cleaned"; \
		echo ""; \
		echo "==================================="; \
		echo "Build Complete!"; \
		echo "==================================="; \
		echo ""; \
		echo "Package: $$DEB_FILE"; \
		ls -lh "$$DEB_FILE"; \
		echo ""; \
		echo "Install with:"; \
		echo "  sudo apt install $$DEB_FILE"; \
		echo ""; \
		echo "Check package contents:"; \
		echo "  dpkg-deb --contents $$DEB_FILE"; \
		echo ""; \
		echo "View package info:"; \
		echo "  dpkg-deb --info $$DEB_FILE"; \
		echo ""; \
	else \
		echo ""; \
		echo "✗ Build failed! Check build.log for details:"; \
		echo "  cat $$BUILD_DIR/build.log"; \
		exit 1; \
	fi

# Install RPM build dependencies (for CentOS/RHEL/Fedora)
install-dev-rpm: setup-venv
	@echo "Installing RPM build dependencies..."
	@if [ -f /etc/redhat-release ]; then \
		echo "[INFO] Red Hat-based system detected - checking for RPM build tools..."; \
		MISSING_PKGS=""; \
		command -v rpmbuild >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpm-build"; \
		command -v rpmdev-setuptree >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpmdevtools"; \
		rpm -q python3-devel >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-devel"; \
		rpm -q python3-setuptools >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-setuptools"; \
		if [ -n "$$MISSING_PKGS" ]; then \
			echo "Missing packages:$$MISSING_PKGS"; \
			echo "Installing RPM build tools..."; \
			if command -v dnf >/dev/null 2>&1; then \
				echo "Running: sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
				sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools || \
				echo "[WARNING] Could not install RPM build tools. Run manually: sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
			else \
				echo "Running: sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
				sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools || \
				echo "[WARNING] Could not install RPM build tools. Run manually: sudo yum install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
			fi; \
		else \
			echo "✓ All RPM build tools already installed"; \
		fi; \
	else \
		echo "[WARNING] Not a Red Hat-based system. RPM build tools may not be available."; \
	fi
	@echo "RPM build environment setup complete!"

install-dev-rpm-suse: setup-venv
	@echo "Installing openSUSE/SLES RPM build dependencies..."
	@if [ -f /etc/os-release ]; then \
		. /etc/os-release; \
		if [ "$$ID" = "opensuse-leap" ] || [ "$$ID" = "opensuse-tumbleweed" ] || [ "$$ID" = "sles" ]; then \
			echo "[INFO] openSUSE/SLES system detected - checking for RPM build tools..."; \
			MISSING_PKGS=""; \
			command -v rpmbuild >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpm-build"; \
			command -v rpmdev-setuptree >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS rpmdevtools"; \
			rpm -q python311-devel >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python311-devel"; \
			rpm -q python3-setuptools >/dev/null 2>&1 || MISSING_PKGS="$$MISSING_PKGS python3-setuptools"; \
			if [ -n "$$MISSING_PKGS" ]; then \
				echo "Missing packages:$$MISSING_PKGS"; \
				echo "Installing RPM build tools..."; \
				echo "Running: sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools"; \
				sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools || \
				echo "[WARNING] Could not install RPM build tools. Run manually: sudo zypper install -y rpm-build rpmdevtools python311-devel python3-setuptools"; \
			else \
				echo "✓ All RPM build tools already installed"; \
			fi; \
		else \
			echo "[WARNING] Not an openSUSE/SLES system. Use install-dev-rpm for Red Hat systems or install-dev-deb for Debian systems."; \
		fi; \
	else \
		echo "[WARNING] Cannot detect OS. RPM build tools may not be available."; \
	fi
	@echo "openSUSE/SLES RPM build environment setup complete!"

# Build CentOS/RHEL/Fedora installer package
installer-rpm:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@echo "=== Building CentOS/RHEL/Fedora .rpm Package ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v rpmbuild >/dev/null 2>&1 || { \
		echo "ERROR: rpmbuild not found."; \
		echo "Install with: sudo dnf install -y rpm-build rpmdevtools python3-devel python3-setuptools"; \
		echo "Or run: make install-dev-rpm"; \
		exit 1; \
	}
	@echo "✓ Build tools available"
	@echo ""; \
	echo "Determining version..."; \
	set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Building version: $$VERSION"; \
		fi; \
	fi; \
	echo ""; \
	echo "Staging the rpmbuild tree as the release workflow does..."; \
	CURRENT_DIR=$$(pwd); \
	BUILD_TEMP="$$CURRENT_DIR/installer/dist/rpmbuild"; \
	OUTPUT_DIR="$$CURRENT_DIR/installer/dist"; \
	mkdir -p "$$OUTPUT_DIR"; \
	rm -rf "$$BUILD_TEMP"; \
	mkdir -p "$$BUILD_TEMP"; \
	PIP="$(LOCAL_PIP)" PYTHON="$(PYTHON_CMD)" sh scripts/vendor-wheels.sh rpm "$$BUILD_TEMP/vendor" "$$(uname -m)"; \
	sh scripts/stage-rpm-source.sh "$$VERSION" "$$BUILD_TEMP" "$$BUILD_TEMP/vendor"; \
	echo ""; \
	case "$(RPM_EL)" in \
		8) set -- --define "el8 1" --define "dist .el8" ;; \
		9) set -- --define "el9 1" ;; \
		azl3) set -- --define "azl 3" --define "dist .azl3" ;; \
		*) echo "ERROR: RPM_EL must be 8, 9 or azl3 (got $(RPM_EL))"; exit 1 ;; \
	esac; \
	echo "Building RPM package (RPM_EL=$(RPM_EL), SYSMANAGE_AGENT_PYTHON=bundle, as released)..."; \
	if (cd "$$BUILD_TEMP" && SYSMANAGE_AGENT_PYTHON=bundle rpmbuild --define "_topdir $$BUILD_TEMP" --define "_rpmformat 4" -bb --nodeps "$$@" SPECS/sysmanage-agent.spec > build.log 2>&1); then \
		BUILD_STATUS=0; \
	else \
		BUILD_STATUS=1; \
		tail -40 "$$BUILD_TEMP/build.log"; \
	fi; \
	if [ $$BUILD_STATUS -eq 0 ]; then \
		echo ""; \
		echo "✓ Package built successfully!"; \
		echo ""; \
		echo "Moving package to output directory..."; \
		RPM_FILE=$$(find "$$BUILD_TEMP/RPMS" -name "sysmanage-agent-$$VERSION-*.rpm" | head -1); \
		if [ -n "$$RPM_FILE" ]; then \
			cp "$$RPM_FILE" "$$OUTPUT_DIR/"; \
			RPM_BASENAME=$$(basename "$$RPM_FILE"); \
			echo "✓ Package moved to $$OUTPUT_DIR/$$RPM_BASENAME"; \
			if rpm -qp --scripts "$$OUTPUT_DIR/$$RPM_BASENAME" | grep -nE '^[[:space:]]*%[A-Za-z_{]'; then \
				echo "ERROR: $$RPM_BASENAME has unexpanded macros in its scriptlets (above)"; \
				exit 1; \
			fi; \
			echo ""; \
			echo "Signing RPM package with GPG..."; \
			if [ -n "$$SKIP_SIGN" ]; then \
				echo "[INFO] SKIP_SIGN is set: the package is left unsigned"; \
			elif gpg --list-keys E033E691377F0AE3 >/dev/null 2>&1; then \
				if [ -n "$$GPG_PASSPHRASE" ]; then \
					echo "Using GPG passphrase from environment variable"; \
					echo "$$GPG_PASSPHRASE" > /tmp/.rpm-gpg-pass-$$$$; \
					chmod 600 /tmp/.rpm-gpg-pass-$$$$; \
					rpmsign --addsign $$(rpmsign --help 2>&1 | grep -q -- --rpmv4 && echo --rpmv4) --define "_gpg_name E033E691377F0AE3" --define "__gpg /usr/bin/gpg" --define "_gpg_sign_cmd_extra_args --batch --passphrase-file /tmp/.rpm-gpg-pass-$$$$ --no-secmem-warning" "$$OUTPUT_DIR/$$RPM_BASENAME" 2>&1 && \
					{ rm -f /tmp/.rpm-gpg-pass-$$$$; echo "✓ Package signed successfully"; } || \
					{ rm -f /tmp/.rpm-gpg-pass-$$$$; echo "ERROR: Failed to sign package"; exit 1; }; \
				elif [ -f "$$CURRENT_DIR/.gpg-passphrase" ]; then \
					echo "Using GPG passphrase from .gpg-passphrase file"; \
					rpmsign --addsign $$(rpmsign --help 2>&1 | grep -q -- --rpmv4 && echo --rpmv4) --define "_gpg_name E033E691377F0AE3" --define "__gpg /usr/bin/gpg" --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $$CURRENT_DIR/.gpg-passphrase --no-secmem-warning" "$$OUTPUT_DIR/$$RPM_BASENAME" 2>&1 && \
					echo "✓ Package signed successfully" || \
					{ echo "ERROR: Failed to sign package"; exit 1; }; \
				else \
					echo ""; \
					echo "ERROR: GPG passphrase not found!"; \
					echo ""; \
					echo "Package signing is required. Please provide your GPG passphrase using one of:"; \
					echo ""; \
					echo "  Option 1: Create .gpg-passphrase file (recommended for local builds):"; \
					echo "    echo 'your-passphrase' > .gpg-passphrase"; \
					echo "    chmod 600 .gpg-passphrase"; \
					echo ""; \
					echo "  Option 2: Set GPG_PASSPHRASE environment variable (for CI/CD):"; \
					echo "    export GPG_PASSPHRASE='your-passphrase'"; \
					echo ""; \
					exit 1; \
				fi; \
			else \
				echo "ERROR: GPG key E033E691377F0AE3 not found!"; \
				echo "Run: gpg --list-keys to verify your key is available"; \
				exit 1; \
			fi; \
			echo ""; \
			echo "Cleaning up temporary build files..."; \
			rm -rf "$$BUILD_TEMP"; \
			echo "✓ Temporary files cleaned"; \
			echo ""; \
			echo "==================================="; \
			echo "Build Complete!"; \
			echo "==================================="; \
			echo ""; \
			echo "Package: $$OUTPUT_DIR/$$RPM_BASENAME"; \
			ls -lh "$$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "Install with:"; \
			echo "  sudo dnf install $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo "  or"; \
			echo "  sudo yum install $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo "  or"; \
			echo "  sudo rpm -ivh $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "Check package contents:"; \
			echo "  rpm -qlp $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
			echo "View package info:"; \
			echo "  rpm -qip $$OUTPUT_DIR/$$RPM_BASENAME"; \
			echo ""; \
		else \
			echo "ERROR: Built RPM not found!"; \
			exit 1; \
		fi; \
	else \
		echo ""; \
		echo "✗ Build failed! Check build.log for details:"; \
		echo "  cat $$BUILD_TEMP/build.log"; \
		exit 1; \
	fi

# Prepare OpenBSD port (copy to /usr/ports/sysutils/sysmanage-agent)
installer-openbsd:
	@echo "=== Preparing OpenBSD Port ==="
	@echo ""
	@echo "OpenBSD uses a ports system rather than pre-built packages."
	@echo "This target will copy the port infrastructure to the ports tree."
	@echo ""
	@CURRENT_DIR=$$(pwd); \
	PORTS_DIR="/usr/ports/sysutils/sysmanage-agent"; \
	SOURCE_DIR="$$CURRENT_DIR/installer/openbsd"; \
	echo "Determining version from git..."; \
	VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
	if [ -z "$$VERSION" ]; then \
		VERSION="0.1.0"; \
		echo "WARNING: No git tags found, using default version: $$VERSION"; \
	else \
		echo "Building version: $$VERSION"; \
	fi; \
	echo ""; \
	echo "Checking source directory..."; \
	if [ ! -d "$$SOURCE_DIR" ]; then \
		echo "ERROR: Source directory not found: $$SOURCE_DIR"; \
		exit 1; \
	fi; \
	echo "✓ Source directory found"; \
	echo ""; \
	echo "Generating OpenBSD PLIST..."; \
	$(PYTHON_CMD) installer/openbsd/generate-plist.py || { \
		echo "ERROR: Failed to generate PLIST"; \
		exit 1; \
	}; \
	echo "✓ PLIST generated"; \
	echo ""; \
	echo "Creating ports directory (requires doas)..."; \
	doas mkdir -p "$$PORTS_DIR" || { \
		echo "ERROR: Failed to create $$PORTS_DIR"; \
		echo "Make sure you have doas privileges"; \
		exit 1; \
	}; \
	echo "✓ Ports directory created/verified: $$PORTS_DIR"; \
	echo ""; \
	echo "Copying port files..."; \
	doas cp -R "$$SOURCE_DIR"/* "$$PORTS_DIR/" || { \
		echo "ERROR: Failed to copy port files"; \
		exit 1; \
	}; \
	echo "✓ Port files copied"; \
	echo ""; \
	echo "Updating version in Makefile to v$$VERSION..."; \
	doas sed -i "s/^GH_TAGNAME =.*/GH_TAGNAME =\t\tv$$VERSION/" "$$PORTS_DIR/Makefile" || { \
		echo "ERROR: Failed to update version in Makefile"; \
		exit 1; \
	}; \
	echo "✓ Version updated to v$$VERSION"; \
	echo ""; \
	echo "Generating distinfo checksums..."; \
	cd "$$PORTS_DIR" && doas make makesum || { \
		echo "ERROR: Failed to generate distinfo checksums"; \
		exit 1; \
	}; \
	echo "✓ Checksums generated"; \
	echo ""; \
	echo "Copying updated distinfo back to source..."; \
	doas cp "$$PORTS_DIR/distinfo" "$$SOURCE_DIR/distinfo" || { \
		echo "ERROR: Failed to copy distinfo back to source"; \
		exit 1; \
	}; \
	echo "✓ Updated distinfo copied to $$SOURCE_DIR/distinfo"; \
	echo ""; \
	echo "==================================="; \
	echo "Port Preparation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Port location: $$PORTS_DIR"; \
	echo ""; \
	echo "Next steps:"; \
	echo ""; \
	echo "1. Build the port:"; \
	echo "   cd $$PORTS_DIR"; \
	echo "   doas make"; \
	echo ""; \
	echo "2. Install the port:"; \
	echo "   doas make install"; \
	echo ""; \
	echo "3. Enable and start the service:"; \
	echo "   doas rcctl enable sysmanage_agent"; \
	echo "   doas rcctl start sysmanage_agent"; \
	echo ""; \
	echo "4. Configure:"; \
	echo "   doas vi /etc/sysmanage-agent/sysmanage-agent.yaml"; \
	echo "   doas rcctl restart sysmanage_agent"; \
	echo ""; \
	echo "For detailed instructions, see:"; \
	echo "  $$CURRENT_DIR/installer/openbsd/README.md"

# Build FreeBSD .pkg package (on FreeBSD).  The package carries its own
# Python (ROADMAP 28.18): set BSD_RUNTIME to the archive CI's bsd-runtime job
# uploads (sysmanage-python-freebsd14-amd64.tar.gz), or one made by
# installer/bsd-python/build-runtime.sh in a FreeBSD 14 VM.  Staged the way
# CI stages it, manifest from installer/freebsd/build_pkg_manifest.py.
installer-freebsd:
	@set -e; \
	if [ -z "$(BSD_RUNTIME)" ] || [ ! -f "$(BSD_RUNTIME)" ]; then \
		echo "ERROR: the FreeBSD package needs its private Python archive."; \
		echo "  1. Download the artifact sysmanage-python-freebsd14-amd64 from a"; \
		echo "     release run (job: BSD private Python (freebsd14)), or build it with"; \
		echo "     installer/bsd-python/build-runtime.sh in a FreeBSD 14 VM."; \
		echo "  2. make installer-freebsd BSD_RUNTIME=/path/to/sysmanage-python-freebsd14-amd64.tar.gz"; \
		exit 1; \
	fi; \
	VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
	if [ -z "$$VERSION" ]; then VERSION="1.0.0"; echo "WARNING: No git tags found, using $$VERSION"; fi; \
	CURRENT_DIR=$$(pwd); \
	BUILD_DIR="$$CURRENT_DIR/build/freebsd"; \
	STAGE="$$BUILD_DIR/staging"; \
	LIB="$$STAGE/usr/local/lib/sysmanage-agent"; \
	rm -rf "$$BUILD_DIR"; \
	mkdir -p "$$LIB" "$$STAGE/usr/local/etc/sysmanage-agent" "$$STAGE/usr/local/etc/rc.d" \
		"$$STAGE/usr/local/etc/sudoers.d" "$$STAGE/usr/local/sbin" \
		"$$STAGE/usr/local/share/doc/sysmanage-agent/sbom"; \
	tar -xzf "$(BSD_RUNTIME)" -C "$$STAGE"; \
	cp -R src "$$LIB/"; \
	find "$$LIB/src" -name __pycache__ -type d -prune -exec rm -rf {} +; \
	cp main.py requirements.txt alembic.ini "$$LIB/"; \
	install -m 0755 installer/freebsd/sysmanage-agent-wrapper.sh "$$LIB/"; \
	cp installer/freebsd/config.yaml.example "$$STAGE/usr/local/etc/sysmanage-agent/"; \
	install -m 0755 installer/freebsd/sysmanage-agent.rc "$$STAGE/usr/local/etc/rc.d/sysmanage_agent"; \
	cp installer/freebsd/sysmanage-agent.sudoers "$$STAGE/usr/local/etc/sudoers.d/sysmanage-agent"; \
	install -m 0755 installer/common/malware-scan "$$STAGE/usr/local/sbin/sysmanage-malware-scan"; \
	sed '1s|.*|#!/usr/local/lib/sysmanage-agent/python/bin/python3.12 -IS|' installer/common/drill-firewall-pf \
		> "$$STAGE/usr/local/sbin/sysmanage-drill-firewall"; \
	chmod 0755 "$$STAGE/usr/local/sbin/sysmanage-drill-firewall"; \
	sed '1s|.*|#!/usr/local/lib/sysmanage-agent/python/bin/python3.12 -IS|' installer/common/agent-helper \
		> "$$STAGE/usr/local/sbin/sysmanage-agent-helper"; \
	chmod 0755 "$$STAGE/usr/local/sbin/sysmanage-agent-helper"; \
	install -m 0644 installer/common/agent-helper-crypto "$$STAGE/usr/local/sbin/sysmanage-agent-helper-crypto"; \
	install -m 0644 installer/common/agent-helper-repos "$$STAGE/usr/local/sbin/sysmanage-agent-helper-repos"; \
	install -m 0644 installer/common/agent-helper-files "$$STAGE/usr/local/sbin/sysmanage-agent-helper-files"; \
	install -m 0644 installer/common/agent-helper-plan "$$STAGE/usr/local/sbin/sysmanage-agent-helper-plan"; \
	install -m 0644 installer/common/agent-helper-run "$$STAGE/usr/local/sbin/sysmanage-agent-helper-run"; \
	install -m 0644 installer/common/agent-helper-ops "$$STAGE/usr/local/sbin/sysmanage-agent-helper-ops"; \
	install -m 0644 installer/common/agent-helper-backup "$$STAGE/usr/local/sbin/sysmanage-agent-helper-backup"; \
	cp installer/common/agent-helper.json "$$STAGE/usr/local/etc/sysmanage-agent-helper.json.sample"; \
	if [ -f sbom/sysmanage-agent-sbom.json ]; then \
		cp sbom/sysmanage-agent-sbom.json "$$STAGE/usr/local/share/doc/sysmanage-agent/sbom/"; \
	fi; \
	$(PYTHON_CMD) installer/freebsd/build_pkg_manifest.py "$$STAGE" "$$VERSION"; \
	pkg create -M "$$STAGE/+MANIFEST" -r "$$STAGE" -o "$$BUILD_DIR"; \
	mkdir -p installer/dist; \
	mv "$$BUILD_DIR/sysmanage-agent-$$VERSION.pkg" installer/dist/; \
	echo "Created installer/dist/sysmanage-agent-$$VERSION.pkg"; \
	echo "Install with: sudo pkg add installer/dist/sysmanage-agent-$$VERSION.pkg"

# Build Alpine .apk packages using Docker (replicates CI/CD Alpine build)
# Supports ALPINE_VERSIONS env var (default: "3.22 3.23 3.24 3.25")
installer-alpine:
	@echo "=== Building Alpine .apk Packages via Docker ==="
	@echo ""
	@# Generated, not in the repository; docker-build.sh packs it.
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@command -v docker >/dev/null 2>&1 || { \
		echo "ERROR: Docker not found."; \
		echo "Docker is required to build Alpine packages."; \
		echo "Install from: https://docs.docker.com/engine/install/"; \
		exit 1; \
	}
	@echo "✓ Docker available"
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Building version: $$VERSION"; \
		fi; \
	fi; \
	ALPINE_VERSIONS="$${ALPINE_VERSIONS:-3.22 3.23 3.24 3.25}"; \
	echo "Alpine versions: $$ALPINE_VERSIONS"; \
	echo ""; \
	mkdir -p installer/dist; \
	for ALPINE_VER in $$ALPINE_VERSIONS; do \
		echo "--- Building for Alpine $$ALPINE_VER ---"; \
		echo ""; \
		docker pull alpine:$$ALPINE_VER; \
		docker run --rm \
			-v "$$(pwd):/workspace" \
			-e VERSION="$$VERSION" \
			alpine:$$ALPINE_VER \
			/workspace/installer/alpine/docker-build.sh; \
		ALPINE_NODOT=$$(echo "$$ALPINE_VER" | tr -d '.'); \
		for pkg in sysmanage-agent-*.apk; do \
			if [ -f "$$pkg" ]; then \
				ARCH_SUFFIX=""; \
				if [ "$$(uname -m)" != x86_64 ]; then ARCH_SUFFIX="-$$(uname -m)"; fi; \
				NEWNAME="sysmanage-agent-$${VERSION}-alpine$${ALPINE_NODOT}$${ARCH_SUFFIX}.apk"; \
				mv "$$pkg" "installer/dist/$$NEWNAME"; \
				echo "  Created: installer/dist/$$NEWNAME"; \
			fi; \
		done; \
		echo ""; \
	done; \
	echo "✓ Alpine packages built successfully!"; \
	echo ""; \
	ls -lh installer/dist/*alpine*.apk 2>/dev/null || echo "WARNING: No .apk files found in installer/dist/"

# Build Windows .msi installer packages (both x64 and ARM64)
installer-msi: installer-msi-all

# Build Windows .msi installer for x64
installer-msi-x64:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@python scripts/update-requirements-prod.py
	@powershell -ExecutionPolicy Bypass -File installer\windows\build-msi.ps1 -Architecture x64

# Build Windows .msi installer for ARM64
installer-msi-arm64:
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@python scripts/update-requirements-prod.py
	@powershell -ExecutionPolicy Bypass -File installer\windows\build-msi.ps1 -Architecture arm64

# Build Windows .msi installers for both x64 and ARM64
installer-msi-all: installer-msi-x64 installer-msi-arm64
	@echo ""
	@echo "=================================="
	@echo "All Windows installers built!"
	@echo "=================================="

# Build NetBSD .tgz package
installer-netbsd:
	@echo "=== Building NetBSD Package ==="
	@VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
	if [ -z "$$VERSION" ]; then VERSION="1.0.0"; echo "WARNING: No git tags found, using $$VERSION"; fi; \
	if [ -z "$(BSD_RUNTIME)" ] || [ ! -f "$(BSD_RUNTIME)" ]; then \
		echo "ERROR: the NetBSD package needs its private Python archive."; \
		echo "  1. Download the artifact sysmanage-python-netbsd10-amd64 from a"; \
		echo "     release run (job: BSD private Python (netbsd10)), or build it with"; \
		echo "     installer/bsd-python/build-runtime.sh in a NetBSD 10 VM."; \
		echo "  2. make installer-netbsd BSD_RUNTIME=/path/to/sysmanage-python-netbsd10-amd64.tar.gz"; \
		exit 1; \
	fi; \
	$(PYTHON_CMD) installer/netbsd/make_package.py --version "$$VERSION" --out installer/dist \
		--runtime "$(BSD_RUNTIME)" && \
	echo "Install with: sudo pkg_add installer/dist/sysmanage-agent-$$VERSION.tgz" && \
	echo "(it installs the rc.d script and the sudoers file; then add sysmanage_agent=YES to /etc/rc.conf)"

# Build Ubuntu Snap package
snap:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Building Ubuntu Snap Package ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v snapcraft >/dev/null 2>&1 || { \
		echo "ERROR: snapcraft not found."; \
		echo "Install with: sudo apt-get install -y snapd snapcraft"; \
		echo "Or run: make install-dev"; \
		exit 1; \
	}
	@echo "✓ Snapcraft available"
	@echo ""
	@echo "Generating requirements-prod.txt from requirements.txt..."
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@echo "✓ requirements-prod.txt generated"
	@echo ""
	@echo "Building snap package..."
	@cd installer/ubuntu-snap && snapcraft pack --destructive-mode --verbose
	@echo ""
	@echo "==================================="; \
	echo "Build Complete!"; \
	echo "==================================="; \
	echo ""; \
	SNAP_FILE=$$(ls installer/ubuntu-snap/*.snap 2>/dev/null | head -1); \
	if [ -n "$$SNAP_FILE" ]; then \
		echo "Package: $$SNAP_FILE"; \
		ls -lh "$$SNAP_FILE"; \
		echo ""; \
		echo "Install with:"; \
		echo "  make snap-install"; \
		echo "  OR"; \
		echo "  sudo snap install $$SNAP_FILE --dangerous --classic"; \
		echo ""; \
		echo "After installation:"; \
		echo "  1. Edit /var/snap/sysmanage-agent/common/sysmanage-agent.yaml"; \
		echo "  2. Start: sudo snap start sysmanage-agent"; \
		echo "  3. Check status: sudo snap services sysmanage-agent"; \
		echo "  4. View logs: sudo snap logs sysmanage-agent"; \
		echo ""; \
	else \
		echo "ERROR: Built snap not found!"; \
		exit 1; \
	fi

# Clean snap build artifacts
snap-clean:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Cleaning Snap Build Artifacts ==="
	@echo ""
	@echo "Removing snap build artifacts..."
	@cd installer/ubuntu-snap && snapcraft clean || true
	@rm -rf installer/ubuntu-snap/*.snap
	@rm -rf installer/ubuntu-snap/prime
	@rm -rf installer/ubuntu-snap/stage
	@rm -rf installer/ubuntu-snap/parts
	@echo "✓ Snap build artifacts cleaned"
	@echo ""

# Install locally built snap package
snap-install:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Installing Snap Package ==="
	@echo ""
	@SNAP_FILE=$$(ls installer/ubuntu-snap/*.snap 2>/dev/null | head -1); \
	if [ -z "$$SNAP_FILE" ]; then \
		echo "ERROR: No snap package found in installer/ubuntu-snap/"; \
		echo "Build one first with: make snap"; \
		exit 1; \
	fi; \
	echo "Found snap package: $$SNAP_FILE"; \
	echo ""; \
	if snap list sysmanage-agent >/dev/null 2>&1; then \
		echo "Existing sysmanage-agent snap detected - upgrading in place..."; \
		echo "(Configuration will be preserved)"; \
		echo ""; \
	else \
		echo "Installing new snap..."; \
		echo ""; \
	fi; \
	sudo snap install "$$SNAP_FILE" --dangerous --classic || { \
		echo "ERROR: Failed to install snap"; \
		exit 1; \
	}; \
	echo ""; \
	echo "==================================="; \
	echo "Installation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Configuration:"; \
	echo "  Config file: /var/snap/sysmanage-agent/common/sysmanage-agent.yaml"; \
	echo ""; \
	echo "Service management:"; \
	echo "  Start:   sudo snap start sysmanage-agent"; \
	echo "  Stop:    sudo snap stop sysmanage-agent"; \
	echo "  Restart: sudo snap restart sysmanage-agent"; \
	echo "  Status:  sudo snap services sysmanage-agent"; \
	echo "  Logs:    sudo snap logs sysmanage-agent -f"; \
	echo ""

# Uninstall snap package
snap-uninstall:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Uninstalling Snap Package ==="
	@echo ""
	@if ! snap list sysmanage-agent >/dev/null 2>&1; then \
		echo "sysmanage-agent snap is not installed"; \
		exit 0; \
	fi
	@echo "Stopping sysmanage-agent service..."
	@sudo snap stop sysmanage-agent 2>/dev/null || true
	@echo "✓ Service stopped"
	@echo ""
	@echo "Backing up configuration..."
	@if [ -f /var/snap/sysmanage-agent/common/sysmanage-agent.yaml ]; then \
		sudo cp /var/snap/sysmanage-agent/common/sysmanage-agent.yaml /tmp/sysmanage-agent.yaml.preserved || true; \
		echo "✓ Configuration backed up"; \
	fi
	@echo ""
	@echo "Removing sysmanage-agent snap..."
	@sudo snap remove sysmanage-agent || { \
		echo "ERROR: Failed to remove snap"; \
		exit 1; \
	}
	@echo "✓ Snap removed"
	@echo ""
	@if [ -f /tmp/sysmanage-agent.yaml.preserved ]; then \
		echo "Restoring configuration..."; \
		sudo mkdir -p /var/snap/sysmanage-agent/common; \
		sudo cp /tmp/sysmanage-agent.yaml.preserved /var/snap/sysmanage-agent/common/sysmanage-agent.yaml || true; \
		sudo rm -f /tmp/sysmanage-agent.yaml.preserved; \
		echo "✓ Configuration restored to /var/snap/sysmanage-agent/common/sysmanage-agent.yaml"; \
		echo ""; \
	fi
	@echo "==================================="; \
	echo "Uninstallation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Configuration preserved at:"; \
	echo "  /var/snap/sysmanage-agent/common/sysmanage-agent.yaml"; \
	echo ""; \
	echo "To completely remove all data including config:"; \
	echo "  sudo rm -rf /var/snap/sysmanage-agent"; \
	echo ""

# Build strict confinement snap package
snap-strict:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Building Ubuntu Snap Package (Strict Confinement) ==="
	@echo ""
	@echo "Checking build dependencies..."
	@command -v snapcraft >/dev/null 2>&1 || { \
		echo "ERROR: snapcraft not found."; \
		echo "Install with: sudo apt-get install -y snapd snapcraft"; \
		echo "Or run: make install-dev"; \
		exit 1; \
	}
	@echo "✓ Snapcraft available"
	@echo ""
	@echo "Building strict confinement snap package in LXD container (pinned Python with OpenSSL 3.5)..."
	@echo ""
	@# VERSION (written by CI) is optional here: without it the snap's version
	@# falls back to the recipe's default.
	@$(PYTHON_CMD) scripts/update-requirements-prod.py
	@tar czf installer/ubuntu-snap-strict/sysmanage-agent-src.tar.gz \
		--exclude='.venv' --exclude='__pycache__' --exclude='*.pyc' --exclude='agent.db' \
		src main.py alembic.ini requirements-prod.txt installer/python/pinned_python.py \
		requirements-lock.txt scripts/requirements_lock.py \
		$$([ -f VERSION ] && echo VERSION)
	@cd installer/ubuntu-snap-strict && snapcraft pack --verbose
	@echo ""
	@echo "==================================="; \
	echo "Build Complete!"; \
	echo "==================================="; \
	echo ""; \
	SNAP_FILE=$$(ls installer/ubuntu-snap-strict/*.snap 2>/dev/null | head -1); \
	if [ -n "$$SNAP_FILE" ]; then \
		echo "Package: $$SNAP_FILE"; \
		ls -lh "$$SNAP_FILE"; \
		echo ""; \
		echo "Install with:"; \
		echo "  make snap-strict-install"; \
		echo "  OR"; \
		echo "  sudo snap install $$SNAP_FILE --dangerous"; \
		echo ""; \
		echo "After installation:"; \
		echo "  1. Edit /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml"; \
		echo "  2. Start: sudo snap start sysmanage-agent-strict"; \
		echo "  3. Check status: sudo snap services sysmanage-agent-strict"; \
		echo "  4. View logs: sudo snap logs sysmanage-agent-strict -f"; \
		echo ""; \
		echo "Note: Strict confinement provides read-only monitoring capabilities."; \
		echo "      For full management features, use 'make snap' (classic confinement)."; \
		echo ""; \
	else \
		echo "ERROR: Built snap not found!"; \
		exit 1; \
	fi

# Clean strict snap build artifacts
snap-strict-clean:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Cleaning Strict Snap Build Artifacts ==="
	@echo ""
	@echo "Removing snap build artifacts..."
	@cd installer/ubuntu-snap-strict && snapcraft clean || true
	@rm -rf installer/ubuntu-snap-strict/*.snap
	@rm -rf installer/ubuntu-snap-strict/prime
	@rm -rf installer/ubuntu-snap-strict/stage
	@rm -rf installer/ubuntu-snap-strict/parts
	@echo "✓ Strict snap build artifacts cleaned"
	@echo ""

# Install locally built strict snap package
snap-strict-install:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Installing Strict Snap Package ==="
	@echo ""
	@SNAP_FILE=$$(ls installer/ubuntu-snap-strict/*.snap 2>/dev/null | head -1); \
	if [ -z "$$SNAP_FILE" ]; then \
		echo "ERROR: No snap package found in installer/ubuntu-snap-strict/"; \
		echo "Build one first with: make snap-strict"; \
		exit 1; \
	fi; \
	echo "Found snap package: $$SNAP_FILE"; \
	echo ""; \
	if snap list sysmanage-agent-strict >/dev/null 2>&1; then \
		echo "Existing sysmanage-agent-strict snap detected - upgrading in place..."; \
		echo "(Configuration will be preserved)"; \
		echo ""; \
	else \
		echo "Installing new snap..."; \
		echo ""; \
	fi; \
	sudo snap install "$$SNAP_FILE" --dangerous || { \
		echo "ERROR: Failed to install snap"; \
		exit 1; \
	}; \
	echo ""; \
	echo "==================================="; \
	echo "Installation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Configuration (using snap commands):"; \
	echo "  Required:"; \
	echo "    sudo snap set sysmanage-agent-strict server-url=\"wss://your-server:8443\""; \
	echo ""; \
	echo "  Optional:"; \
	echo "    sudo snap set sysmanage-agent-strict server-token=\"YOUR_TOKEN\""; \
	echo "    sudo snap set sysmanage-agent-strict log-level=\"INFO|WARNING|ERROR|CRITICAL\""; \
	echo "    sudo snap set sysmanage-agent-strict verify-ssl=true"; \
	echo "    sudo snap set sysmanage-agent-strict reconnect-interval=30"; \
	echo ""; \
	echo "  View settings:"; \
	echo "    sudo snap get sysmanage-agent-strict"; \
	echo ""; \
	echo "  Config file (auto-generated):"; \
	echo "    /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml"; \
	echo ""; \
	echo "Service management:"; \
	echo "  Start:   sudo snap start sysmanage-agent-strict"; \
	echo "  Stop:    sudo snap stop sysmanage-agent-strict"; \
	echo "  Restart: sudo snap restart sysmanage-agent-strict"; \
	echo "  Status:  sudo snap services sysmanage-agent-strict"; \
	echo "  Logs:    sudo snap logs sysmanage-agent-strict -f"; \
	echo ""; \
	echo "Note: Configuration changes auto-restart the service."; \
	echo ""

# Uninstall strict snap package
snap-strict-uninstall:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Uninstalling Strict Snap Package ==="
	@echo ""
	@if ! snap list sysmanage-agent-strict >/dev/null 2>&1; then \
		echo "sysmanage-agent-strict snap is not installed"; \
		exit 0; \
	fi
	@echo "Stopping sysmanage-agent-strict service..."
	@sudo snap stop sysmanage-agent-strict 2>/dev/null || true
	@echo "✓ Service stopped"
	@echo ""
	@echo "Backing up configuration..."
	@if [ -f /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml ]; then \
		sudo cp /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml /tmp/sysmanage-agent-strict.yaml.preserved || true; \
		echo "✓ Configuration backed up"; \
	fi
	@echo ""
	@echo "Removing sysmanage-agent-strict snap..."
	@sudo snap remove sysmanage-agent-strict || { \
		echo "ERROR: Failed to remove snap"; \
		exit 1; \
	}
	@echo "✓ Snap removed"
	@echo ""
	@if [ -f /tmp/sysmanage-agent-strict.yaml.preserved ]; then \
		echo "Restoring configuration..."; \
		sudo mkdir -p /var/snap/sysmanage-agent-strict/common; \
		sudo cp /tmp/sysmanage-agent-strict.yaml.preserved /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml || true; \
		sudo rm -f /tmp/sysmanage-agent-strict.yaml.preserved; \
		echo "✓ Configuration restored to /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml"; \
		echo ""; \
	fi
	@echo "==================================="; \
	echo "Uninstallation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Configuration preserved at:"; \
	echo "  /var/snap/sysmanage-agent-strict/common/sysmanage-agent.yaml"; \
	echo ""; \
	echo "To completely remove all data including config:"; \
	echo "  sudo rm -rf /var/snap/sysmanage-agent-strict"; \
	echo ""

# Publish strict snap to store (edge channel)
snap-strict-publish:
	@if [ "$$(uname -s)" != "Linux" ] || ! [ -f /etc/lsb-release ] || ! grep -q Ubuntu /etc/lsb-release 2>/dev/null; then \
		echo "ERROR: Snap packaging is only supported on Ubuntu systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "=== Publishing Strict Snap to Store (Edge Channel) ==="
	@echo ""
	@SNAP_FILE=$$(ls -t installer/ubuntu-snap-strict/sysmanage-agent-strict_*.snap 2>/dev/null | head -1); \
	if [ -z "$$SNAP_FILE" ]; then \
		echo "ERROR: No snap file found in installer/ubuntu-snap-strict/"; \
		echo "Run 'make snap-strict' first to build the snap."; \
		exit 1; \
	fi; \
	echo "Found snap: $$SNAP_FILE"; \
	echo ""; \
	echo "This will:"; \
	echo "  1. Login to Snapcraft (if not already logged in)"; \
	echo "  2. Register 'sysmanage-agent-strict' name (if not registered)"; \
	echo "  3. Upload and release to edge channel"; \
	echo ""; \
	read -p "Continue? [y/N] " -n 1 -r; \
	echo ""; \
	if [[ ! $$REPLY =~ ^[Yy]$$ ]]; then \
		echo "Aborted."; \
		exit 1; \
	fi; \
	echo ""; \
	echo "Step 1: Logging in to Snapcraft..."; \
	if ! snapcraft whoami >/dev/null 2>&1; then \
		snapcraft login || { \
			echo "ERROR: Failed to login to Snapcraft"; \
			exit 1; \
		}; \
	else \
		echo "✓ Already logged in as $$(snapcraft whoami | grep email | awk '{print $$2}')"; \
	fi; \
	echo ""; \
	echo "Step 2: Registering snap name..."; \
	if snapcraft register sysmanage-agent-strict 2>&1 | grep -q "already registered"; then \
		echo "✓ Name already registered"; \
	elif snapcraft register sysmanage-agent-strict; then \
		echo "✓ Name registered successfully"; \
	else \
		echo "ERROR: Failed to register snap name"; \
		exit 1; \
	fi; \
	echo ""; \
	echo "Step 3: Uploading to edge channel..."; \
	snapcraft upload --release=edge "$$SNAP_FILE" || { \
		echo "ERROR: Failed to upload snap"; \
		exit 1; \
	}; \
	echo ""; \
	echo "==================================="; \
	echo "Publication Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "Your snap has been published to the edge channel."; \
	echo ""; \
	echo "View your snap:"; \
	echo "  https://snapcraft.io/sysmanage-agent-strict"; \
	echo ""; \
	echo "Check status:"; \
	echo "  snapcraft status sysmanage-agent-strict"; \
	echo ""; \
	echo "Install from edge:"; \
	echo "  sudo snap install sysmanage-agent-strict --edge"; \
	echo ""; \
	echo "Promote to other channels when ready:"; \
	echo "  snapcraft release sysmanage-agent-strict <revision> beta"; \
	echo "  snapcraft release sysmanage-agent-strict <revision> candidate"; \
	echo "  snapcraft release sysmanage-agent-strict <revision> stable"; \
	echo ""

# Build Flatpak package
flatpak:
	@echo "=== Building Flatpak Package ==="
	@echo ""
	@# Check for supported Linux distributions
	@if [ "$$(uname -s)" != "Linux" ]; then \
		echo "ERROR: Flatpak packaging is only supported on Linux systems."; \
		echo "Current system: $$(uname -s)"; \
		exit 1; \
	fi
	@echo "Checking build dependencies..."
	@command -v flatpak >/dev/null 2>&1 || { \
		echo "ERROR: flatpak not found."; \
		echo "Install with your package manager:"; \
		echo "  Ubuntu/Debian: sudo apt-get install -y flatpak flatpak-builder"; \
		echo "  Fedora/RHEL:   sudo dnf install -y flatpak flatpak-builder"; \
		echo "  openSUSE:      sudo zypper install -y flatpak flatpak-builder"; \
		echo "Or run: make install-dev"; \
		exit 1; \
	}
	@command -v flatpak-builder >/dev/null 2>&1 || { \
		echo "ERROR: flatpak-builder not found."; \
		echo "Install with your package manager:"; \
		echo "  Ubuntu/Debian: sudo apt-get install -y flatpak-builder"; \
		echo "  Fedora/RHEL:   sudo dnf install -y flatpak-builder"; \
		echo "  openSUSE:      sudo zypper install -y flatpak-builder"; \
		echo "Or run: make install-dev"; \
		exit 1; \
	}
	@echo "✓ Flatpak tools available"
	@echo ""
	@# Check for Flathub runtime (user installation)
	@if ! flatpak remote-list --user | grep -q flathub; then \
		echo "Flathub repository not configured. Adding for user..."; \
		flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo || { \
			echo "ERROR: Failed to add Flathub repository"; \
			exit 1; \
		}; \
	fi
	@echo "✓ Flathub repository configured (user)"
	@echo ""
	@# Install Freedesktop runtime and SDK if not present (user installation)
	@if ! flatpak list --user --runtime | grep -q "org.freedesktop.Platform.*25.08"; then \
		echo "Installing Freedesktop Platform 25.08 (user)..."; \
		flatpak install -y --user flathub org.freedesktop.Platform/x86_64/25.08 || { \
			echo "ERROR: Failed to install Freedesktop Platform"; \
			exit 1; \
		}; \
	else \
		echo "✓ Freedesktop Platform 25.08 already installed"; \
	fi
	@if ! flatpak list --user --runtime | grep -q "org.freedesktop.Sdk.*25.08"; then \
		echo "Installing Freedesktop SDK 25.08 (user)..."; \
		flatpak install -y --user flathub org.freedesktop.Sdk/x86_64/25.08 || { \
			echo "ERROR: Failed to install Freedesktop SDK"; \
			exit 1; \
		}; \
	else \
		echo "✓ Freedesktop SDK 25.08 already installed"; \
	fi
	@echo "✓ Required runtimes installed"
	@echo ""
	@# Get version
	@if [ -f VERSION ]; then \
		VERSION=$$(cat VERSION); \
	else \
		VERSION=$$(git describe --tags --always 2>/dev/null || echo "dev"); \
	fi; \
	echo "Building Flatpak for version: $$VERSION"; \
	echo ""
	@# Copy service scripts to flatpak directory
	@echo "Copying service scripts..."
	@cp installer/flatpak/sysmanage-service-install.sh installer/flatpak/sysmanage-service-install.sh.tmp 2>/dev/null || true
	@cp installer/flatpak/sysmanage-service-uninstall.sh installer/flatpak/sysmanage-service-uninstall.sh.tmp 2>/dev/null || true
	@echo "✓ Service scripts ready"
	@echo ""
	@# Create source tarball
	@echo "Creating source tarball..."
	@tar czf installer/flatpak/sysmanage-agent-src.tar.gz \
		--exclude='.venv' \
		--exclude='.git' \
		--exclude='__pycache__' \
		--exclude='*.pyc' \
		--exclude='.pytest_cache' \
		--exclude='agent.db' \
		src main.py alembic.ini requirements.txt
	@echo "✓ Source tarball created"
	@echo ""
	@# The runtime requirements are the hash-pinned lock, as in the release
	@# job (build-and-release.yml build-flatpak) and the .deb: the
	@# flatpak's pip installs from it with --require-hashes --no-index.
	@echo "Creating runtime requirements (requirements-lock.txt)..."
	@cp requirements-lock.txt installer/flatpak/requirements-runtime.txt
	@echo "✓ Runtime requirements created"
	@echo ""
	@# The wheels for the flatpak's CPython 3.12 (x86_64), each then held to
	@# BOTH its digests in the lock (ROADMAP 28.28).
	@echo "Downloading Python dependencies..."
	@rm -rf installer/flatpak/pypi-dependencies
	@mkdir -p installer/flatpak/pypi-dependencies
	@pip3 download --require-hashes -r requirements-lock.txt -d installer/flatpak/pypi-dependencies \
		--python-version 3.12 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--platform manylinux_2_24_x86_64 \
		--platform manylinux_2_28_x86_64 \
		--only-binary=:all:
	@python3 -I scripts/requirements_lock.py verify installer/flatpak/pypi-dependencies requirements-lock.txt
	@echo "✓ Python dependencies downloaded ($(ls -1 installer/flatpak/pypi-dependencies 2>/dev/null | wc -l) files)"
	@echo ""
	@# Create tarball of dependencies (with the directory structure preserved)
	@echo "Creating dependencies tarball..."
	@cd installer/flatpak/pypi-dependencies && tar czf ../pypi-dependencies.tar.gz .
	@echo "✓ Dependencies tarball created"
	@echo ""
	@# Update version in metainfo
	@if [ -f VERSION ]; then \
		VERSION=$$(cat VERSION); \
		sed -i "s/VERSION_PLACEHOLDER/$$VERSION/" installer/flatpak/org.sysmanage.Agent.metainfo.xml; \
	fi
	@echo "Building Flatpak package..."
	@echo "This may take several minutes (downloading runtime, building Python dependencies)..."
	@echo ""
	@cd installer/flatpak && flatpak-builder --force-clean --repo=repo builddir org.sysmanage.Agent.yaml
	@echo ""
	@echo "Creating Flatpak bundle..."
	@if [ -f VERSION ]; then \
		VERSION=$$(cat VERSION); \
	else \
		VERSION=$$(git describe --tags --always 2>/dev/null || echo "dev"); \
	fi; \
	cd installer/flatpak && flatpak build-bundle repo sysmanage-agent-$$VERSION.flatpak org.sysmanage.Agent
	@echo ""
	@echo "==================================="; \
	echo "Build Complete!"; \
	echo "==================================="; \
	echo ""; \
	if [ -f VERSION ]; then \
		VERSION=$$(cat VERSION); \
	else \
		VERSION=$$(git describe --tags --always 2>/dev/null || echo "dev"); \
	fi; \
	FLATPAK_FILE="installer/flatpak/sysmanage-agent-$$VERSION.flatpak"; \
	if [ -f "$$FLATPAK_FILE" ]; then \
		echo "Package: $$FLATPAK_FILE"; \
		ls -lh "$$FLATPAK_FILE"; \
		echo ""; \
		echo "Install with:"; \
		echo "  make flatpak-install"; \
		echo "  OR"; \
		echo "  flatpak install --user $$FLATPAK_FILE"; \
		echo ""; \
		echo "After installation:"; \
		echo "  1. Configure at ~/.var/app/org.sysmanage.Agent/config/sysmanage/sysmanage-agent.yaml"; \
		echo "  2. Run: flatpak run org.sysmanage.Agent"; \
		echo "  3. View logs: journalctl --user -f GLIB_DOMAIN=flatpak"; \
		echo ""; \
		echo "Note: This Flatpak provides read-only monitoring capabilities."; \
		echo "      For full management features, use native packages (DEB/RPM)."; \
		echo ""; \
	else \
		echo "ERROR: Built flatpak not found!"; \
		exit 1; \
	fi

# Clean flatpak build artifacts
flatpak-clean:
	@echo "=== Cleaning Flatpak Build Artifacts ==="
	@echo ""
	@echo "Removing flatpak build artifacts..."
	@rm -rf installer/flatpak/builddir
	@rm -rf installer/flatpak/repo
	@rm -rf installer/flatpak/.flatpak-builder
	@rm -rf installer/flatpak/pypi-dependencies
	@rm -f installer/flatpak/*.flatpak
	@rm -f installer/flatpak/sysmanage-agent-src.tar.gz
	@rm -f installer/flatpak/pypi-dependencies.tar.gz
	@rm -f installer/flatpak/requirements-runtime.txt
	@echo "✓ Flatpak build artifacts cleaned"
	@echo ""

# Install locally built flatpak package
flatpak-install:
	@echo "=== Installing Flatpak Package ==="
	@echo ""
	@if [ -f VERSION ]; then \
		VERSION=$$(cat VERSION); \
	else \
		VERSION=$$(git describe --tags --always 2>/dev/null || echo "dev"); \
	fi; \
	FLATPAK_FILE="installer/flatpak/sysmanage-agent-$$VERSION.flatpak"; \
	if [ ! -f "$$FLATPAK_FILE" ]; then \
		echo "ERROR: No flatpak package found at $$FLATPAK_FILE"; \
		echo "Build one first with: make flatpak"; \
		exit 1; \
	fi; \
	echo "Found flatpak package: $$FLATPAK_FILE"; \
	echo ""; \
	if flatpak list --app | grep -q "org.sysmanage.Agent"; then \
		echo "Existing org.sysmanage.Agent flatpak detected - updating..."; \
		flatpak update -y --user org.sysmanage.Agent || { \
			echo "Update failed, trying reinstall..."; \
			flatpak uninstall -y --user org.sysmanage.Agent || true; \
			flatpak install -y --user "$$FLATPAK_FILE" || { \
				echo "ERROR: Failed to install flatpak"; \
				exit 1; \
			}; \
		}; \
	else \
		echo "Installing new flatpak..."; \
		echo ""; \
		flatpak install -y --user "$$FLATPAK_FILE" || { \
			echo "ERROR: Failed to install flatpak"; \
			exit 1; \
		}; \
	fi; \
	echo ""; \
	bash installer/flatpak/post-install.sh

# Uninstall flatpak package
flatpak-uninstall:
	@echo "=== Uninstalling Flatpak Package ==="
	@echo ""
	@if ! flatpak list --app | grep -q "org.sysmanage.Agent"; then \
		echo "org.sysmanage.Agent is not installed"; \
		exit 0; \
	fi
	@echo "Uninstalling org.sysmanage.Agent..."
	@flatpak uninstall -y --user org.sysmanage.Agent || { \
		echo "ERROR: Failed to uninstall flatpak"; \
		exit 1; \
	}
	@echo "✓ Flatpak removed"
	@echo ""
	@echo "==================================="; \
	echo "Uninstallation Complete!"; \
	echo "==================================="; \
	echo ""; \
	echo "To remove configuration data:"; \
	echo "  rm -rf ~/.var/app/org.sysmanage.Agent"; \
	echo ""

# SBOM (Software Bill of Materials) generation target
sbom:
	@echo "=================================================="
	@echo "Generating Software Bill of Materials (CycloneDX)"
	@echo "=================================================="
	@echo ""
	@echo "Creating SBOM output directory..."
	@mkdir -p sbom
	@echo "✓ Directory created: ./sbom/"
	@echo ""
	@echo "Generating the Python SBOM from requirements-lock.txt (the exact"
	@echo "runtime versions; cyclonedx-bom pinned with hashes, own venv)..."
	@$(PYTHON_CMD) scripts/make_sbom.py requirements-lock.txt sbom/sysmanage-agent-sbom.json
	@echo "✓ Python SBOM generated: sbom/sysmanage-agent-sbom.json"
	@echo ""
	@echo "=================================================="
	@echo "SBOM Generation Complete!"
	@echo "=================================================="
	@echo ""
	@echo "Generated files:"
	@ls -lh sbom/*.json
	@echo ""
	@echo "You can view the SBOM with:"
	@echo "  cat sbom/sysmanage-agent-sbom.json | jq ."
	@echo ""
	@echo "Or upload it to vulnerability scanning tools that support CycloneDX format."

# =============================================================================
# Deploy targets - Local build & publish infrastructure
# =============================================================================

# Version resolution: VERSION env var > git tag > fallback 0.1.0
# Usage: VERSION=1.2.3 make <target>

# Check deployment tool dependencies
deploy-check-deps:
	@echo "=================================================="
	@echo "Checking Deployment Tool Dependencies"
	@echo "=================================================="
	@echo ""
	@MISSING=0; \
	WARN=0; \
	OS_TYPE=$$(uname -s); \
	echo "Detected OS: $$OS_TYPE"; \
	echo ""; \
	\
	echo "=== All Platforms ==="; \
	echo ""; \
	echo "--- Version Detection ---"; \
	if command -v git >/dev/null 2>&1; then \
		echo "  [OK] git"; \
		TAG=$$(git describe --tags --abbrev=0 2>/dev/null || true); \
		if [ -n "$$TAG" ]; then \
			echo "  [OK] Git tag found: $$TAG"; \
		else \
			echo "  [WARN] No git tags found (set VERSION env var to override)"; \
			WARN=1; \
		fi; \
	else \
		echo "  [MISSING] git"; \
		MISSING=1; \
	fi; \
	echo ""; \
	\
	echo "--- Checksums ---"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		echo "  [OK] sha256sum"; \
	elif command -v shasum >/dev/null 2>&1; then \
		echo "  [OK] shasum (will use shasum -a 256)"; \
	elif command -v sha256 >/dev/null 2>&1; then \
		echo "  [OK] sha256 (OpenBSD)"; \
	else \
		echo "  [MISSING] sha256sum / shasum / sha256"; \
		MISSING=1; \
	fi; \
	echo ""; \
	\
	echo "--- SBOM Generation ---"; \
	if $(PYTHON_CMD) -c "import cyclonedx_py" 2>/dev/null; then \
		echo "  [OK] cyclonedx-bom (Python)"; \
	else \
		echo "  [MISSING] cyclonedx-bom"; \
		echo "  Install: pip3 install cyclonedx-bom"; \
		MISSING=1; \
	fi; \
	echo ""; \
	\
	echo "--- Docs Repository ---"; \
	DOCS_REPO="$${DOCS_REPO:-$(HOME)/dev/sysmanage-docs}"; \
	if [ -d "$$DOCS_REPO" ]; then \
		echo "  [OK] sysmanage-docs found at $$DOCS_REPO"; \
	else \
		echo "  [MISSING] sysmanage-docs not found at $$DOCS_REPO"; \
		echo "  Clone it or set DOCS_REPO env var to the correct path"; \
		MISSING=1; \
	fi; \
	echo ""; \
	\
	if [ "$$OS_TYPE" = "Linux" ]; then \
		echo "=== Linux Deploy Targets ==="; \
		echo ""; \
		\
		echo "--- Launchpad PPA (Ubuntu source packages) ---"; \
		for cmd in dch debuild debsign dput gpg; do \
			if command -v $$cmd >/dev/null 2>&1; then \
				echo "  [OK] $$cmd"; \
			else \
				echo "  [MISSING] $$cmd"; \
				MISSING=1; \
			fi; \
		done; \
		if ! command -v dch >/dev/null 2>&1 || ! command -v debuild >/dev/null 2>&1; then \
			echo "  Install: sudo apt-get install -y devscripts debhelper dh-python python3-all python3-setuptools dput-ng gnupg"; \
		fi; \
		if command -v gpg >/dev/null 2>&1; then \
			GPG_KEY=$$(gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep sec | head -1); \
			if [ -n "$$GPG_KEY" ]; then \
				echo "  [OK] GPG signing key found"; \
			else \
				echo "  [WARN] No GPG signing key found (needed for Launchpad uploads)"; \
				echo "  Import a key or set LAUNCHPAD_GPG_KEY env var"; \
				WARN=1; \
			fi; \
		fi; \
		echo ""; \
		\
		echo "--- OBS (openSUSE Build Service) ---"; \
		if command -v osc >/dev/null 2>&1; then \
			echo "  [OK] osc"; \
		else \
			echo "  [MISSING] osc"; \
			echo "  Install: sudo apt-get install -y osc"; \
			MISSING=1; \
		fi; \
		if [ -f "$$HOME/.config/osc/oscrc" ]; then \
			echo "  [OK] OBS credentials (~/.config/osc/oscrc)"; \
		elif [ -n "$$OBS_USERNAME" ] && [ -n "$$OBS_PASSWORD" ]; then \
			echo "  [OK] OBS credentials (OBS_USERNAME + OBS_PASSWORD env vars)"; \
		else \
			echo "  [WARN] No OBS credentials found"; \
			echo "  Configure ~/.config/osc/oscrc or set OBS_USERNAME + OBS_PASSWORD env vars"; \
			WARN=1; \
		fi; \
		echo ""; \
		\
		echo "--- COPR (Fedora Community Build Service) ---"; \
		for cmd in copr-cli rpmbuild; do \
			if command -v $$cmd >/dev/null 2>&1; then \
				echo "  [OK] $$cmd"; \
			else \
				echo "  [MISSING] $$cmd"; \
				MISSING=1; \
			fi; \
		done; \
		if ! command -v copr-cli >/dev/null 2>&1; then \
			echo "  Install: pip3 install copr-cli"; \
		fi; \
		if ! command -v rpmbuild >/dev/null 2>&1; then \
			echo "  Install: sudo apt-get install -y rpm || sudo dnf install -y rpm-build"; \
		fi; \
		if [ -f "$$HOME/.config/copr" ]; then \
			echo "  [OK] COPR credentials (~/.config/copr)"; \
		elif [ -n "$$COPR_LOGIN" ] && [ -n "$$COPR_API_TOKEN" ] && [ -n "$$COPR_USERNAME" ]; then \
			echo "  [OK] COPR credentials (COPR_LOGIN + COPR_API_TOKEN + COPR_USERNAME env vars)"; \
		else \
			echo "  [WARN] No COPR credentials found"; \
			echo "  Configure ~/.config/copr or set COPR_LOGIN + COPR_API_TOKEN + COPR_USERNAME env vars"; \
			WARN=1; \
		fi; \
		echo ""; \
		\
		echo "--- Snap Store ---"; \
		if command -v snapcraft >/dev/null 2>&1; then \
			echo "  [OK] snapcraft"; \
			if snapcraft whoami >/dev/null 2>&1; then \
				echo "  [OK] Snap Store login active"; \
			else \
				echo "  [WARN] Not logged in to Snap Store"; \
				echo "  Run: snapcraft login"; \
				WARN=1; \
			fi; \
		else \
			echo "  [MISSING] snapcraft"; \
			echo "  Install: sudo snap install snapcraft --classic"; \
			MISSING=1; \
		fi; \
		echo ""; \
		\
		echo "--- Docs Repo Metadata Tools ---"; \
		for cmd in dpkg-scanpackages createrepo_c; do \
			if command -v $$cmd >/dev/null 2>&1; then \
				echo "  [OK] $$cmd"; \
			else \
				echo "  [MISSING] $$cmd"; \
				MISSING=1; \
			fi; \
		done; \
		if ! command -v dpkg-scanpackages >/dev/null 2>&1; then \
			echo "  Install: sudo apt-get install -y dpkg-dev"; \
		fi; \
		if ! command -v createrepo_c >/dev/null 2>&1; then \
			echo "  Install: sudo apt-get install -y createrepo-c || sudo dnf install -y createrepo_c"; \
		fi; \
		echo ""; \
		\
		echo "--- Docker (Alpine package builds) ---"; \
		if command -v docker >/dev/null 2>&1; then \
			echo "  [OK] docker"; \
			if docker info >/dev/null 2>&1; then \
				echo "  [OK] Docker daemon accessible"; \
			else \
				echo "  [WARN] Docker installed but daemon not accessible"; \
				echo "  Ensure Docker is running and your user is in the docker group"; \
				WARN=1; \
			fi; \
		else \
			echo "  [MISSING] docker (optional - needed for installer-alpine)"; \
			echo "  Install from: https://docs.docker.com/engine/install/"; \
		fi; \
		echo ""; \
		\
		echo "--- Flatpak ---"; \
		if command -v flatpak-builder >/dev/null 2>&1; then \
			echo "  [OK] flatpak-builder"; \
		else \
			echo "  [MISSING] flatpak-builder (optional - needed for flatpak target)"; \
			echo "  Install: sudo apt-get install -y flatpak flatpak-builder"; \
		fi; \
		if command -v flatpak >/dev/null 2>&1; then \
			echo "  [OK] flatpak"; \
		else \
			echo "  [MISSING] flatpak (optional - needed for flatpak target)"; \
		fi; \
		echo ""; \
	\
	elif [ "$$OS_TYPE" = "Darwin" ]; then \
		echo "=== macOS Packaging Tools ==="; \
		echo ""; \
		for cmd in pkgbuild productbuild; do \
			if command -v $$cmd >/dev/null 2>&1; then \
				echo "  [OK] $$cmd"; \
			else \
				echo "  [MISSING] $$cmd"; \
				echo "  Install: xcode-select --install"; \
				MISSING=1; \
			fi; \
		done; \
		echo ""; \
		echo "(Launchpad, OBS, COPR, Snap targets are Linux-only -- skipped)"; \
		echo ""; \
	\
	elif echo "$$OS_TYPE" | grep -qE "^(MINGW|MSYS)"; then \
		echo "=== Windows Packaging Tools ==="; \
		echo ""; \
		if command -v powershell >/dev/null 2>&1 || command -v powershell.exe >/dev/null 2>&1; then \
			echo "  [OK] PowerShell"; \
		else \
			echo "  [MISSING] PowerShell"; \
			MISSING=1; \
		fi; \
		if command -v wix >/dev/null 2>&1 || command -v dotnet >/dev/null 2>&1; then \
			echo "  [OK] WiX Toolset / .NET SDK"; \
		else \
			echo "  [WARN] WiX Toolset v4 not detected"; \
			echo "  Install: dotnet tool install --global wix"; \
			WARN=1; \
		fi; \
		echo ""; \
		echo "(Launchpad, OBS, COPR, Snap targets are Linux-only -- skipped)"; \
		echo ""; \
	\
	elif [ "$$OS_TYPE" = "FreeBSD" ]; then \
		echo "=== FreeBSD Packaging Tools ==="; \
		echo ""; \
		if command -v pkg >/dev/null 2>&1; then \
			echo "  [OK] pkg"; \
		else \
			echo "  [MISSING] pkg"; \
			MISSING=1; \
		fi; \
		echo ""; \
		echo "(Launchpad, OBS, COPR, Snap targets are Linux-only -- skipped)"; \
		echo ""; \
	\
	elif [ "$$OS_TYPE" = "NetBSD" ]; then \
		echo "=== NetBSD Packaging Tools ==="; \
		echo ""; \
		if command -v pkg_create >/dev/null 2>&1; then \
			echo "  [OK] pkg_create"; \
		else \
			echo "  [MISSING] pkg_create"; \
			MISSING=1; \
		fi; \
		echo ""; \
		echo "(Launchpad, OBS, COPR, Snap targets are Linux-only -- skipped)"; \
		echo ""; \
	\
	elif [ "$$OS_TYPE" = "OpenBSD" ]; then \
		echo "=== OpenBSD Packaging Tools ==="; \
		echo ""; \
		if command -v tar >/dev/null 2>&1; then \
			echo "  [OK] tar (for port tarball creation)"; \
		else \
			echo "  [MISSING] tar"; \
			MISSING=1; \
		fi; \
		echo ""; \
		echo "(Launchpad, OBS, COPR, Snap targets are Linux-only -- skipped)"; \
		echo ""; \
	\
	else \
		echo "=== Unknown Platform: $$OS_TYPE ==="; \
		echo ""; \
		echo "  No platform-specific checks available."; \
		echo ""; \
	fi; \
	\
	echo "=========================================="; \
	echo "Summary"; \
	echo "=========================================="; \
	echo ""; \
	if [ $$MISSING -eq 0 ] && [ $$WARN -eq 0 ]; then \
		echo "All deployment tools and credentials are configured."; \
	elif [ $$MISSING -eq 0 ]; then \
		echo "All required tools are installed."; \
		echo "Some credentials/config may need attention (see [WARN] items above)."; \
	else \
		echo "Some required tools are missing (see [MISSING] items above)."; \
		if [ $$WARN -ne 0 ]; then \
			echo "Some credentials/config may also need attention (see [WARN] items)."; \
		fi; \
	fi

# Generate SHA256 checksums for all packages in installer/dist/
checksums:
	@echo "=================================================="
	@echo "Generating SHA256 Checksums"
	@echo "=================================================="
	@echo ""
	@if [ ! -d installer/dist ] || [ -z "$$(ls -A installer/dist/ 2>/dev/null)" ]; then \
		echo "ERROR: No packages found in installer/dist/"; \
		echo "Run a package build target first (e.g., make installer-deb)"; \
		exit 1; \
	fi
	@set -e; \
	cd installer/dist; \
	if command -v sha256sum >/dev/null 2>&1; then \
		SHA256CMD="sha256sum"; \
	elif command -v shasum >/dev/null 2>&1; then \
		SHA256CMD="shasum -a 256"; \
	elif command -v sha256 >/dev/null 2>&1; then \
		SHA256CMD="sha256 -r"; \
	else \
		echo "ERROR: No SHA256 tool found (sha256sum, shasum, or sha256)"; \
		exit 1; \
	fi; \
	COUNT=0; \
	for f in *; do \
		[ -f "$$f" ] || continue; \
		case "$$f" in \
			*.sha256) continue ;; \
			*) \
				$$SHA256CMD "$$f" > "$$f.sha256"; \
				echo "  $$f.sha256"; \
				COUNT=$$((COUNT + 1)); \
				;; \
		esac; \
	done; \
	echo ""; \
	echo "Generated $$COUNT checksum files in installer/dist/"

# Generate release notes markdown
release-notes:
	@echo "=================================================="
	@echo "Generating Release Notes"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	mkdir -p installer/dist; \
	NOTES="installer/dist/release-notes-$$VERSION.md"; \
	echo "# SysManage Agent v$$VERSION Release Notes" > "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "Release date: $$(date -u +%Y-%m-%d)" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "## Installation" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### Ubuntu/Debian (APT)" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "# Add the PPA" >> "$$NOTES"; \
	echo "sudo add-apt-repository ppa:bceverly/sysmanage-agent" >> "$$NOTES"; \
	echo "sudo apt update" >> "$$NOTES"; \
	echo "sudo apt install sysmanage-agent" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### Fedora/RHEL/CentOS (COPR)" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "sudo dnf copr enable bceverly/sysmanage-agent" >> "$$NOTES"; \
	echo "sudo dnf install sysmanage-agent" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### openSUSE (OBS)" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "# Add the OBS repository for your distribution" >> "$$NOTES"; \
	echo "sudo zypper install sysmanage-agent" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### Snap (Edge Channel)" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "sudo snap install sysmanage-agent-strict --edge" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### macOS" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "# Download the .pkg installer from the releases page" >> "$$NOTES"; \
	echo "sudo installer -pkg sysmanage-agent-$$VERSION-macos.pkg -target /" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "### FreeBSD" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "pkg install sysmanage-agent" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "## Verify Downloads" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "SHA256 checksums are provided for all packages. Verify with:" >> "$$NOTES"; \
	echo '```bash' >> "$$NOTES"; \
	echo "sha256sum -c <package-file>.sha256" >> "$$NOTES"; \
	echo '```' >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "## Software Bill of Materials" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "SBOM file in CycloneDX JSON format is available:" >> "$$NOTES"; \
	echo "- \`sysmanage-agent-sbom.json\` - Python dependencies" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "## Packages" >> "$$NOTES"; \
	echo "" >> "$$NOTES"; \
	echo "| Platform | Package |" >> "$$NOTES"; \
	echo "|----------|---------|" >> "$$NOTES"; \
	if [ -d installer/dist ]; then \
		for f in installer/dist/*; do \
			case "$$f" in \
				*.sha256|*.md) continue ;; \
				*) echo "| $$(basename $$f | sed 's/.*\.//' | tr '[:lower:]' '[:upper:]') | \`$$(basename $$f)\` |" >> "$$NOTES" ;; \
			esac; \
		done; \
	fi; \
	echo "" >> "$$NOTES"; \
	echo "Generated: $$NOTES"

# Deploy to Launchpad PPA
# Usage: LAUNCHPAD_RELEASES="noble jammy" make deploy-launchpad
# Default releases: resolute noble jammy
deploy-launchpad:
	@echo "=================================================="
	@echo "Deploy to Launchpad PPA"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	\
	RELEASES="$${LAUNCHPAD_RELEASES:-resolute noble jammy}"; \
	echo "Target releases: $$RELEASES"; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	for cmd in dch debuild debsign dput gpg; do \
		command -v $$cmd >/dev/null 2>&1 || { \
			echo "ERROR: $$cmd not found."; \
			echo "Install with: sudo apt-get install -y devscripts debhelper dh-python python3-all python3-setuptools dput-ng gnupg"; \
			exit 1; \
		}; \
	done; \
	echo "Build tools available"; \
	\
	GPG_KEY_ID="$${LAUNCHPAD_GPG_KEY:-}"; \
	if [ -z "$$GPG_KEY_ID" ]; then \
		GPG_KEY_ID=$$(gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep sec | awk '{print $$2}' | cut -d'/' -f2 | head -1); \
	fi; \
	if [ -z "$$GPG_KEY_ID" ]; then \
		echo "ERROR: No GPG key found."; \
		echo "Either import a GPG key to ~/.gnupg/ or set LAUNCHPAD_GPG_KEY env var"; \
		exit 1; \
	fi; \
	echo "Using GPG key: $$GPG_KEY_ID"; \
	echo ""; \
	\
	echo "Pre-warming GPG agent (you may be prompted for your passphrase)..."; \
	export GPG_TTY=$$(tty); \
	echo "test" | gpg --local-user "$$GPG_KEY_ID" --sign --armor -o /dev/null || \
	{ echo "ERROR: GPG signing failed. Please unlock your key first with:"; \
	  echo "  export GPG_TTY=\$$(tty) && gpg --sign --armor /dev/null"; \
	  exit 1; }; \
	echo "GPG agent ready"; \
	echo ""; \
	\
	if dput --version 2>&1 | grep -q "dput-ng"; then \
		mkdir -p ~/.dput.d/profiles; \
		printf '{\n  "fqdn": "ppa.launchpad.net",\n  "incoming": "~bceverly/ubuntu/sysmanage-agent",\n  "method": "ftp",\n  "allow_unsigned_uploads": false\n}\n' > ~/.dput.d/profiles/launchpad.json; \
	else \
		if ! grep -q '^\[launchpad\]' ~/.dput.cf 2>/dev/null; then \
			printf '\n[launchpad]\nfqdn = ppa.launchpad.net\nmethod = ftp\nincoming = ~bceverly/ubuntu/sysmanage-agent/\nlogin = anonymous\nallow_unsigned_uploads = 0\n' >> ~/.dput.cf; \
		fi; \
	fi; \
	echo "Configured dput for Launchpad PPA"; \
	echo ""; \
	\
	echo "Generating requirements-prod.txt..."; \
	$(PYTHON_CMD) scripts/update-requirements-prod.py; \
	\
	echo "Generating SBOM..."; \
	$(MAKE) sbom; \
	echo ""; \
	\
	export DEBFULLNAME="Bryan Everly"; \
	export DEBEMAIL="bryan@theeverlys.com"; \
	\
	for RELEASE in $$RELEASES; do \
		echo "=========================================="; \
		echo "Building source package for Ubuntu $$RELEASE"; \
		echo "Version: $$VERSION"; \
		echo "=========================================="; \
		\
		case "$$RELEASE" in \
			jammy) PYTHON_VERSION="3.10" ;; \
			noble) PYTHON_VERSION="3.12" ;; \
			resolute) PYTHON_VERSION="3.14" ;; \
			*) PYTHON_VERSION="3.12" ;; \
		esac; \
		echo "Target Python version: $$PYTHON_VERSION"; \
		\
		echo "Creating vendor directory for Python $$PYTHON_VERSION..."; \
		rm -rf vendor; \
		mkdir -p vendor; \
		pip3 download --require-hashes -r requirements-lock-pip.txt -d vendor --only-binary=:all:; \
		pip3 download --require-hashes -r requirements-lock.txt -d vendor \
			--python-version "$$PYTHON_VERSION" \
			--platform manylinux2014_x86_64 \
			--platform manylinux_2_17_x86_64 \
			--only-binary=:all:; \
		echo "Downloaded $$(ls -1 vendor/*.whl 2>/dev/null | wc -l) wheels"; \
		python3 -I scripts/requirements_lock.py verify vendor requirements-lock.txt requirements-lock-pip.txt || exit 1; \
		\
		WORK_DIR="/tmp/sysmanage-agent-$$RELEASE"; \
		rm -rf "$$WORK_DIR"; \
		mkdir -p "$$WORK_DIR"; \
		\
		cp -r . "$$WORK_DIR/"; \
		cd "$$WORK_DIR"; \
		\
		if [ -d "installer/ubuntu/debian" ]; then \
			cp -r installer/ubuntu/debian .; \
		else \
			echo "Error: debian directory not found at installer/ubuntu/debian"; \
			exit 1; \
		fi; \
		\
		dch -v "$${VERSION}+ppa1~$${RELEASE}1" -D "$$RELEASE" "New upstream release $${VERSION}"; \
		\
		debuild -S -sa -us -uc; \
		\
		cd ..; \
		\
		if [ -n "$$LAUNCHPAD_GPG_PASSPHRASE" ]; then \
			echo "$$LAUNCHPAD_GPG_PASSPHRASE" > "/tmp/gpg-passphrase-$$RELEASE"; \
			debsign --re-sign -p"gpg --batch --yes --passphrase-file /tmp/gpg-passphrase-$$RELEASE" \
				-k"$$GPG_KEY_ID!" "sysmanage-agent_$${VERSION}+ppa1~$${RELEASE}1_source.changes"; \
			rm -f "/tmp/gpg-passphrase-$$RELEASE"; \
		else \
			debsign --re-sign -k"$$GPG_KEY_ID!" "sysmanage-agent_$${VERSION}+ppa1~$${RELEASE}1_source.changes"; \
		fi; \
		\
		dput launchpad "sysmanage-agent_$${VERSION}+ppa1~$${RELEASE}1_source.changes"; \
		\
		echo "Uploaded to Launchpad PPA for $$RELEASE"; \
		echo ""; \
		\
		cd "$(CURDIR)"; \
	done; \
	\
	rm -rf vendor; \
	\
	echo "=========================================="; \
	echo "All Launchpad uploads complete!"; \
	echo "=========================================="; \
	echo ""; \
	echo "View build status at:"; \
	echo "  https://launchpad.net/~bceverly/+archive/ubuntu/sysmanage-agent"

# Deploy to openSUSE Build Service
deploy-obs:
	@echo "=================================================="
	@echo "Deploy to openSUSE Build Service (OBS)"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	command -v osc >/dev/null 2>&1 || { \
		echo "ERROR: osc not found."; \
		echo "Install with: sudo apt-get install -y osc"; \
		exit 1; \
	}; \
	echo "osc available"; \
	\
	OBS_USER="$${OBS_USERNAME:-}"; \
	if [ -z "$$OBS_USER" ] && [ -f ~/.config/osc/oscrc ]; then \
		OBS_USER=$$(grep "^user" ~/.config/osc/oscrc 2>/dev/null | head -1 | sed 's/^user[[:space:]]*=[[:space:]]*//');\
	fi; \
	if [ -z "$$OBS_USER" ]; then \
		echo "ERROR: OBS credentials not configured."; \
		echo "Either configure ~/.config/osc/oscrc or set OBS_USERNAME and OBS_PASSWORD env vars"; \
		exit 1; \
	fi; \
	\
	if [ -n "$$OBS_USERNAME" ] && [ -n "$$OBS_PASSWORD" ]; then \
		mkdir -p ~/.config/osc; \
		printf '[general]\napiurl = https://api.opensuse.org\n\n[https://api.opensuse.org]\nuser = %s\npass = %s\n' "$$OBS_USERNAME" "$$OBS_PASSWORD" > ~/.config/osc/oscrc; \
		chmod 600 ~/.config/osc/oscrc; \
		echo "OBS credentials configured from env vars"; \
	fi; \
	echo "OBS user: $$OBS_USER"; \
	echo ""; \
	\
	echo "Generating requirements-prod.txt..."; \
	$(PYTHON_CMD) scripts/update-requirements-prod.py; \
	\
	WORKSPACE="$(CURDIR)"; \
	\
	OBS_DIR="/tmp/obs-sysmanage-agent"; \
	rm -rf "$$OBS_DIR"; \
	mkdir -p "$$OBS_DIR"; \
	cd "$$OBS_DIR"; \
	\
	echo "Checking out OBS package home:$$OBS_USER/sysmanage-agent"; \
	osc checkout "home:$$OBS_USER/sysmanage-agent"; \
	cd "home:$$OBS_USER/sysmanage-agent"; \
	\
	echo "Copying spec file and rpmlintrc..."; \
	cp "$$WORKSPACE/installer/opensuse/sysmanage-agent.spec" .; \
	cp "$$WORKSPACE/installer/opensuse/sysmanage-agent-rpmlintrc" . 2>/dev/null || true; \
	\
	sed -i "s/^Version:.*/Version:        $$VERSION/" sysmanage-agent.spec; \
	\
	echo "Creating source tarball..."; \
	TAR_NAME="sysmanage-agent-$$VERSION"; \
	rm -rf "/tmp/$$TAR_NAME"; \
	mkdir -p "/tmp/$$TAR_NAME"; \
	cp -r "$$WORKSPACE/src" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/main.py" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/alembic.ini" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements-prod.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements-lock.txt" "$$WORKSPACE/requirements-lock-pip.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/README.md" "/tmp/$$TAR_NAME/" || touch "/tmp/$$TAR_NAME/README.md"; \
	cp "$$WORKSPACE/LICENSE" "/tmp/$$TAR_NAME/" || touch "/tmp/$$TAR_NAME/LICENSE"; \
	mkdir -p "/tmp/$$TAR_NAME/installer/opensuse"; \
	cp "$$WORKSPACE/installer/opensuse/"*.service "/tmp/$$TAR_NAME/installer/opensuse/" || true; \
	mkdir -p "/tmp/$$TAR_NAME/installer/common"; \
	cp "$$WORKSPACE/installer/common/ensure-venv.sh" "/tmp/$$TAR_NAME/installer/common/"; \
	cp "$$WORKSPACE/installer/opensuse/"*.sudoers "/tmp/$$TAR_NAME/installer/opensuse/" || true; \
	cp "$$WORKSPACE/installer/opensuse/"*.example "/tmp/$$TAR_NAME/installer/opensuse/" || true; \
	cd /tmp; \
	tar czf "sysmanage-agent-$$VERSION.tar.gz" "$$TAR_NAME/"; \
	echo "Created source tarball: sysmanage-agent-$$VERSION.tar.gz"; \
	\
	echo "Creating vendor tarball (Python 3.11 wheels)..."; \
	rm -rf /tmp/vendor; \
	mkdir -p /tmp/vendor; \
	echo "Downloading pip wheel (needed to upgrade old pip in build chroot)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock-pip.txt" -d /tmp/vendor --only-binary=:all:; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 311 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--only-binary=:all:; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 311 \
		--platform manylinux2014_aarch64 \
		--platform manylinux_2_17_aarch64 \
		--only-binary=:all:; \
	python3 -I "$$WORKSPACE/scripts/requirements_lock.py" verify /tmp/vendor "$$WORKSPACE/requirements-lock.txt" "$$WORKSPACE/requirements-lock-pip.txt" || exit 1; \
	cd /tmp; \
	tar czf "sysmanage-agent-vendor-$$VERSION.tar.gz" vendor/; \
	echo "Created vendor tarball: sysmanage-agent-vendor-$$VERSION.tar.gz"; \
	\
	cp "sysmanage-agent-$$VERSION.tar.gz" "$$OBS_DIR/home:$$OBS_USER/sysmanage-agent/"; \
	cp "sysmanage-agent-vendor-$$VERSION.tar.gz" "$$OBS_DIR/home:$$OBS_USER/sysmanage-agent/"; \
	\
	cd "$$OBS_DIR/home:$$OBS_USER/sysmanage-agent"; \
	osc remove *.tar.gz 2>/dev/null || true; \
	osc add "sysmanage-agent-$$VERSION.tar.gz"; \
	osc add "sysmanage-agent-vendor-$$VERSION.tar.gz"; \
	osc add sysmanage-agent.spec 2>/dev/null || true; \
	if [ -f sysmanage-agent-rpmlintrc ]; then \
		osc add sysmanage-agent-rpmlintrc 2>/dev/null || true; \
	fi; \
	\
	echo "Committing to OBS..."; \
	osc commit -m "Release version $$VERSION"; \
	\
	echo ""; \
	echo "=========================================="; \
	echo "Uploaded version $$VERSION to OBS"; \
	echo "=========================================="; \
	echo ""; \
	echo "View build status at:"; \
	echo "  https://build.opensuse.org/package/show/home:$$OBS_USER/sysmanage-agent"

# Deploy to Fedora Copr
deploy-copr:
	@echo "=================================================="
	@echo "Deploy to Fedora Copr"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	for cmd in copr-cli rpmbuild; do \
		command -v $$cmd >/dev/null 2>&1 || { \
			echo "ERROR: $$cmd not found."; \
			if [ "$$cmd" = "copr-cli" ]; then \
				echo "Install with: pip3 install copr-cli"; \
			else \
				echo "Install with: sudo apt-get install -y rpm || sudo dnf install -y rpm-build"; \
			fi; \
			exit 1; \
		}; \
	done; \
	echo "Build tools available"; \
	\
	COPR_USER="$${COPR_USERNAME:-}"; \
	if [ -z "$$COPR_USER" ] && [ -f ~/.config/copr ]; then \
		COPR_USER=$$(grep "^username" ~/.config/copr 2>/dev/null | head -1 | awk '{print $$3}'); \
	fi; \
	if [ -z "$$COPR_USER" ]; then \
		echo "ERROR: Copr credentials not configured."; \
		echo "Either configure ~/.config/copr or set COPR_LOGIN, COPR_API_TOKEN, and COPR_USERNAME env vars"; \
		exit 1; \
	fi; \
	\
	if [ -n "$$COPR_LOGIN" ] && [ -n "$$COPR_API_TOKEN" ] && [ -n "$$COPR_USERNAME" ]; then \
		mkdir -p ~/.config; \
		printf '[copr-cli]\nlogin = %s\nusername = %s\ntoken = %s\ncopr_url = https://copr.fedorainfracloud.org\n' "$$COPR_LOGIN" "$$COPR_USERNAME" "$$COPR_API_TOKEN" > ~/.config/copr; \
		chmod 600 ~/.config/copr; \
		echo "Copr credentials configured from env vars"; \
	fi; \
	echo "Copr user: $$COPR_USER"; \
	echo ""; \
	\
	echo "Generating requirements-prod.txt..."; \
	$(PYTHON_CMD) scripts/update-requirements-prod.py; \
	\
	WORKSPACE="$(CURDIR)"; \
	\
	echo "Creating source tarball..."; \
	TAR_NAME="sysmanage-agent-$$VERSION"; \
	rm -rf "/tmp/$$TAR_NAME"; \
	mkdir -p "/tmp/$$TAR_NAME"; \
	cp -r "$$WORKSPACE/src" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/main.py" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/alembic.ini" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements-prod.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/requirements-lock.txt" "$$WORKSPACE/requirements-lock-pip.txt" "/tmp/$$TAR_NAME/"; \
	cp "$$WORKSPACE/README.md" "/tmp/$$TAR_NAME/" || touch "/tmp/$$TAR_NAME/README.md"; \
	cp "$$WORKSPACE/LICENSE" "/tmp/$$TAR_NAME/" || touch "/tmp/$$TAR_NAME/LICENSE"; \
	mkdir -p "/tmp/$$TAR_NAME/installer/centos" "/tmp/$$TAR_NAME/installer/common" "/tmp/$$TAR_NAME/installer/python"; \
	cp "$$WORKSPACE/installer/centos/"*.service "$$WORKSPACE/installer/centos/"*.sudoers "$$WORKSPACE/installer/centos/"*.example "/tmp/$$TAR_NAME/installer/centos/"; \
	cp "$$WORKSPACE/installer/common/ensure-venv.sh" "$$WORKSPACE/installer/common/malware-scan" "$$WORKSPACE/installer/common/drill-firewall" "$$WORKSPACE/installer/common/agent-helper" "$$WORKSPACE/installer/common/agent-helper-crypto" "$$WORKSPACE/installer/common/agent-helper-repos" "$$WORKSPACE/installer/common/agent-helper-files" "$$WORKSPACE/installer/common/agent-helper-plan" "$$WORKSPACE/installer/common/agent-helper-run" "$$WORKSPACE/installer/common/agent-helper-ops" "$$WORKSPACE/installer/common/agent-helper-backup" "$$WORKSPACE/installer/common/agent-helper.json" "/tmp/$$TAR_NAME/installer/common/"; \
	cp "$$WORKSPACE/installer/python/pinned_python.py" "$$WORKSPACE/installer/python/venv-python.sh" "/tmp/$$TAR_NAME/installer/python/"; \
	cd /tmp; \
	tar czf "sysmanage-agent-$$VERSION.tar.gz" "$$TAR_NAME/"; \
	echo "Created source tarball: sysmanage-agent-$$VERSION.tar.gz"; \
	\
	echo "Creating vendor tarball (Python 3.11 + 3.12 + 3.13 + 3.14 wheels)..."; \
	rm -rf /tmp/vendor; \
	mkdir -p /tmp/vendor; \
	echo "Downloading pip wheel (needed to upgrade old pip in EPEL 8 build chroot)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock-pip.txt" -d /tmp/vendor --only-binary=:all:; \
	echo "Downloading wheels for Python 3.11 x86_64 (EPEL 8)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.11.11 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.11 aarch64..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.11.11 \
		--platform manylinux2014_aarch64 \
		--platform manylinux_2_17_aarch64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.12 x86_64 (EPEL 10, CentOS Stream 10)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.12.11 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.12 aarch64..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.12.11 \
		--platform manylinux2014_aarch64 \
		--platform manylinux_2_17_aarch64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.13 x86_64 (Fedora 41, 42)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.13.1 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.13 aarch64..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.13.1 \
		--platform manylinux2014_aarch64 \
		--platform manylinux_2_17_aarch64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.14 x86_64 (Fedora 43)..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.14.0 \
		--platform manylinux2014_x86_64 \
		--platform manylinux_2_17_x86_64 \
		--only-binary=:all:; \
	echo "Downloading wheels for Python 3.14 aarch64..."; \
	pip3 download --require-hashes -r "$$WORKSPACE/requirements-lock.txt" -d /tmp/vendor \
		--python-version 3.14.0 \
		--platform manylinux2014_aarch64 \
		--platform manylinux_2_17_aarch64 \
		--only-binary=:all:; \
	echo "Total wheels: $$(ls -1 /tmp/vendor/*.whl 2>/dev/null | wc -l)"; \
	: "Every file against BOTH digests (ROADMAP 28.28)."; \
	python3 -I "$$WORKSPACE/scripts/requirements_lock.py" verify /tmp/vendor "$$WORKSPACE/requirements-lock.txt" "$$WORKSPACE/requirements-lock-pip.txt" || exit 1; \
	\
	for pkg in websockets PyYAML aiohttp cryptography SQLAlchemy alembic; do \
		pkg_lower=$$(echo "$$pkg" | tr '[:upper:]' '[:lower:]' | tr '-' '_'); \
		if ls /tmp/vendor/$${pkg_lower}* 1>/dev/null 2>&1 || ls /tmp/vendor/$${pkg}* 1>/dev/null 2>&1; then \
			echo "  $$pkg found"; \
		else \
			echo "  WARNING: $$pkg not found in vendor directory"; \
		fi; \
	done; \
	\
	for triple in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do \
		python3 "$$WORKSPACE/installer/python/pinned_python.py" download --dest /tmp/vendor/python --triple "$$triple" || exit 1; \
	done; \
	cd /tmp; \
	tar czf "sysmanage-agent-vendor-$$VERSION.tar.gz" vendor/; \
	echo "Created vendor tarball: sysmanage-agent-vendor-$$VERSION.tar.gz"; \
	\
	echo ""; \
	echo "Copying to rpmbuild directory..."; \
	mkdir -p ~/rpmbuild/SOURCES; \
	cp "/tmp/sysmanage-agent-$$VERSION.tar.gz" ~/rpmbuild/SOURCES/; \
	cp "/tmp/sysmanage-agent-vendor-$$VERSION.tar.gz" ~/rpmbuild/SOURCES/; \
	\
	echo "Creating SRPM..."; \
	cp "$$WORKSPACE/installer/centos/sysmanage-agent.spec" ~/rpmbuild/SOURCES/; \
	cd ~/rpmbuild/SOURCES; \
	sed -i "s/^Version:.*/Version:        $$VERSION/" sysmanage-agent.spec; \
	rpmbuild -bs sysmanage-agent.spec --define "_topdir $$HOME/rpmbuild" --define "_rpmformat 4"; \
	\
	SRPM=$$(find ~/rpmbuild/SRPMS -name "sysmanage-agent-*.src.rpm" | head -1); \
	echo "Created SRPM: $$SRPM"; \
	\
	echo ""; \
	echo "Uploading SRPM to Copr..."; \
	copr-cli build "$$COPR_USER/sysmanage-agent" "$$SRPM"; \
	\
	echo ""; \
	echo "=========================================="; \
	echo "Uploaded version $$VERSION to Copr"; \
	echo "=========================================="; \
	echo ""; \
	echo "View build status at:"; \
	echo "  https://copr.fedorainfracloud.org/coprs/$$COPR_USER/sysmanage-agent/builds/"

# Deploy snap to Snap Store (wraps snap-strict-publish, edge channel)
deploy-snap:
	@echo "=================================================="
	@echo "Deploy Snap to Snap Store (Edge Channel)"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	command -v snapcraft >/dev/null 2>&1 || { \
		echo "ERROR: snapcraft not found."; \
		echo "Install with: sudo snap install snapcraft --classic"; \
		exit 1; \
	}; \
	\
	echo "Creating VERSION file..."; \
	echo "$$VERSION" > VERSION; \
	\
	echo "Creating source tarball for snap..."; \
	tar czf installer/ubuntu-snap-strict/sysmanage-agent-src.tar.gz \
		--exclude='.venv' \
		--exclude='.git' \
		--exclude='__pycache__' \
		--exclude='*.pyc' \
		--exclude='.pytest_cache' \
		--exclude='agent.db' \
		src main.py alembic.ini VERSION; \
	\
	echo "Building strict confinement snap..."; \
	cd installer/ubuntu-snap-strict && snapcraft pack --verbose; \
	cd "$(CURDIR)"; \
	\
	SNAP_FILE=$$(ls -t installer/ubuntu-snap-strict/sysmanage-agent-strict_*.snap 2>/dev/null | head -1); \
	if [ -z "$$SNAP_FILE" ]; then \
		echo "ERROR: No snap file produced in installer/ubuntu-snap-strict/"; \
		exit 1; \
	fi; \
	echo "Built snap: $$SNAP_FILE"; \
	\
	echo ""; \
	echo "Uploading to Snap Store (edge channel)..."; \
	for i in 1 2 3 4 5; do \
		echo "Attempt $$i of 5..."; \
		if snapcraft upload --release=edge "$$SNAP_FILE"; then \
			echo "Upload successful!"; \
			break; \
		fi; \
		if [ $$i -eq 5 ]; then \
			echo "All upload attempts failed"; \
			exit 1; \
		fi; \
		echo "Upload failed, waiting 30 seconds before retry..."; \
		sleep 30; \
	done; \
	\
	echo ""; \
	echo "=========================================="; \
	echo "Published to Snap Store (edge channel)"; \
	echo "=========================================="; \
	echo ""; \
	echo "Install with: sudo snap install sysmanage-agent-strict --edge"; \
	echo "View at: https://snapcraft.io/sysmanage-agent-strict"

# Stage packages into local sysmanage-docs repo (incremental/additive)
# Usage: DOCS_REPO=/path/to/sysmanage-docs make deploy-docs-repo
deploy-docs-repo:
	@echo "=================================================="
	@echo "Stage Packages to sysmanage-docs Repository"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	DOCS_REPO="$${DOCS_REPO:-$(HOME)/dev/sysmanage-docs}"; \
	if [ ! -d "$$DOCS_REPO" ]; then \
		echo "ERROR: sysmanage-docs repo not found at $$DOCS_REPO"; \
		echo "Set DOCS_REPO env var to the correct path"; \
		exit 1; \
	fi; \
	echo "Docs repo: $$DOCS_REPO"; \
	echo ""; \
	\
	STAGED=""; \
	MISSING=""; \
	\
	echo "--- Staging DEB packages ---"; \
	DEB_FILES=$$(ls installer/dist/*.deb 2>/dev/null || true); \
	if [ -n "$$DEB_FILES" ]; then \
		DEB_DIR="$$DOCS_REPO/repo/agent/deb/pool/main/$${VERSION}-1"; \
		mkdir -p "$$DEB_DIR"; \
		for f in $$DEB_FILES; do \
			cp "$$f" "$$DEB_DIR/"; \
			echo "  Staged: $$(basename $$f) -> $$DEB_DIR/"; \
		done; \
		STAGED="$$STAGED deb"; \
		echo "  Regenerating DEB metadata..."; \
		"$(CURDIR)/scripts/build-apt-repo.sh" "$$DOCS_REPO/repo/agent/deb" || { \
			echo "  [ERROR] apt metadata generation FAILED - not publishing a repo apt would reject"; \
			exit 1; \
		}; \
		cd "$(CURDIR)"; \
		echo "  DEB metadata updated"; \
	else \
		echo "  No .deb packages found in installer/dist/"; \
		MISSING="$$MISSING deb"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging RPM packages ---"; \
	RPM_FILES=$$(ls installer/dist/*.rpm 2>/dev/null || true); \
	if [ -n "$$RPM_FILES" ]; then \
		for f in $$RPM_FILES; do \
			BASENAME=$$(basename "$$f"); \
			if echo "$$BASENAME" | grep -q "\.el9\."; then \
				TARGET="el9"; \
			elif echo "$$BASENAME" | grep -q "\.el8\."; then \
				TARGET="el8"; \
			elif echo "$$BASENAME" | grep -q "opensuse-leap"; then \
				TARGET="opensuse-leap"; \
			elif echo "$$BASENAME" | grep -q "opensuse-tumbleweed"; then \
				TARGET="opensuse-tumbleweed"; \
			elif echo "$$BASENAME" | grep -q "sles"; then \
				TARGET="sles"; \
			else \
				TARGET="el9"; \
			fi; \
			if [ -x "$$DOCS_REPO/repo/agent/rpm/update-repo.sh" ]; then \
				echo "  Staging $$BASENAME via update-repo.sh (target: $$TARGET)..."; \
				"$$DOCS_REPO/repo/agent/rpm/update-repo.sh" "$$f" "$$TARGET" 2>/dev/null || true; \
			else \
				echo "  Staging $$BASENAME -> $$TARGET/"; \
				case "$$TARGET" in \
					el8) RPM_DIR="$$DOCS_REPO/repo/agent/rpm/el8/x86_64" ;; \
					el9) RPM_DIR="$$DOCS_REPO/repo/agent/rpm/el9/x86_64" ;; \
					opensuse-leap) RPM_DIR="$$DOCS_REPO/repo/agent/rpm/opensuse-leap/15/x86_64" ;; \
					opensuse-tumbleweed) RPM_DIR="$$DOCS_REPO/repo/agent/rpm/opensuse-tumbleweed/x86_64" ;; \
					sles) RPM_DIR="$$DOCS_REPO/repo/agent/rpm/sles/15/x86_64" ;; \
				esac; \
				mkdir -p "$$RPM_DIR"; \
				cp "$$f" "$$RPM_DIR/"; \
				if command -v createrepo_c >/dev/null 2>&1; then \
					cd "$$RPM_DIR" && createrepo_c . 2>/dev/null || true; \
					cd "$(CURDIR)"; \
				fi; \
			fi; \
		done; \
		STAGED="$$STAGED rpm"; \
	else \
		echo "  No .rpm packages found in installer/dist/"; \
		MISSING="$$MISSING rpm"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging macOS packages ---"; \
	PKG_FILES=$$(ls installer/dist/*macos*.pkg installer/dist/*darwin*.pkg 2>/dev/null || true); \
	if [ -n "$$PKG_FILES" ]; then \
		for f in $$PKG_FILES; do \
			if [ -x "$$DOCS_REPO/repo/agent/mac/update-repo.sh" ]; then \
				echo "  Staging $$(basename $$f) via update-repo.sh..."; \
				"$$DOCS_REPO/repo/agent/mac/update-repo.sh" "$$f" 2>/dev/null || true; \
			else \
				MAC_DIR="$$DOCS_REPO/repo/agent/mac/packages/$$VERSION"; \
				mkdir -p "$$MAC_DIR"; \
				cp "$$f" "$$MAC_DIR/"; \
				if [ -f "$$f.sha256" ]; then cp "$$f.sha256" "$$MAC_DIR/"; fi; \
				echo "  Staged: $$(basename $$f) -> $$MAC_DIR/"; \
			fi; \
		done; \
		STAGED="$$STAGED macos"; \
	else \
		echo "  No macOS packages found in installer/dist/"; \
		MISSING="$$MISSING macos"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging Windows packages ---"; \
	MSI_FILES=$$(ls installer/dist/*.msi 2>/dev/null || true); \
	if [ -n "$$MSI_FILES" ]; then \
		WIN_DIR="$$DOCS_REPO/repo/agent/windows/packages/$$VERSION"; \
		mkdir -p "$$WIN_DIR"; \
		for f in $$MSI_FILES; do \
			cp "$$f" "$$WIN_DIR/"; \
			if [ -f "$$f.sha256" ]; then cp "$$f.sha256" "$$WIN_DIR/"; fi; \
			echo "  Staged: $$(basename $$f) -> $$WIN_DIR/"; \
		done; \
		STAGED="$$STAGED windows"; \
	else \
		echo "  No .msi packages found in installer/dist/"; \
		MISSING="$$MISSING windows"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging FreeBSD packages ---"; \
	FBSD_FILES=$$(ls installer/dist/*freebsd*.pkg installer/dist/*freebsd*.txz 2>/dev/null || true); \
	if [ -n "$$FBSD_FILES" ]; then \
		FBSD_DIR="$$DOCS_REPO/repo/agent/freebsd/$$VERSION"; \
		mkdir -p "$$FBSD_DIR"; \
		for f in $$FBSD_FILES; do \
			cp "$$f" "$$FBSD_DIR/"; \
			echo "  Staged: $$(basename $$f) -> $$FBSD_DIR/"; \
		done; \
		STAGED="$$STAGED freebsd"; \
	else \
		echo "  No FreeBSD packages found in installer/dist/"; \
		MISSING="$$MISSING freebsd"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging OpenBSD packages ---"; \
	OBSD_FILES=$$(ls installer/dist/*openbsd* 2>/dev/null || true); \
	if [ -n "$$OBSD_FILES" ]; then \
		OBSD_DIR="$$DOCS_REPO/repo/agent/openbsd/$$VERSION"; \
		mkdir -p "$$OBSD_DIR"; \
		for f in $$OBSD_FILES; do \
			[ -f "$$f" ] || continue; \
			cp "$$f" "$$OBSD_DIR/"; \
			if [ -f "$$f.sha256" ]; then cp "$$f.sha256" "$$OBSD_DIR/"; fi; \
			echo "  Staged: $$(basename $$f) -> $$OBSD_DIR/"; \
		done; \
		STAGED="$$STAGED openbsd"; \
	else \
		echo "  No OpenBSD packages found"; \
		MISSING="$$MISSING openbsd"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging NetBSD packages ---"; \
	NBSD_FILES=$$(ls installer/dist/*netbsd* 2>/dev/null || true); \
	if [ -n "$$NBSD_FILES" ]; then \
		NBSD_DIR="$$DOCS_REPO/repo/agent/netbsd/$$VERSION"; \
		mkdir -p "$$NBSD_DIR"; \
		for f in $$NBSD_FILES; do \
			[ -f "$$f" ] || continue; \
			cp "$$f" "$$NBSD_DIR/"; \
			if [ -f "$$f.sha256" ]; then cp "$$f.sha256" "$$NBSD_DIR/"; fi; \
			echo "  Staged: $$(basename $$f) -> $$NBSD_DIR/"; \
		done; \
		STAGED="$$STAGED netbsd"; \
	else \
		echo "  No NetBSD packages found"; \
		MISSING="$$MISSING netbsd"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging Alpine packages ---"; \
	APK_FILES=$$(ls installer/dist/*alpine*.apk 2>/dev/null || true); \
	if [ -n "$$APK_FILES" ]; then \
		APK_DIR="$$DOCS_REPO/repo/agent/alpine/$$VERSION"; \
		mkdir -p "$$APK_DIR"; \
		for f in $$APK_FILES; do \
			cp "$$f" "$$APK_DIR/"; \
			if [ -f "$$f.sha256" ]; then cp "$$f.sha256" "$$APK_DIR/"; fi; \
			echo "  Staged: $$(basename $$f) -> $$APK_DIR/"; \
		done; \
		STAGED="$$STAGED alpine"; \
	else \
		echo "  No Alpine .apk packages found in installer/dist/"; \
		MISSING="$$MISSING alpine"; \
	fi; \
	echo ""; \
	\
	echo "--- Staging checksums and SBOMs ---"; \
	if [ -d sbom ]; then \
		SBOM_DIR="$$DOCS_REPO/repo/agent/sbom/$$VERSION"; \
		mkdir -p "$$SBOM_DIR"; \
		cp sbom/*.json "$$SBOM_DIR/" 2>/dev/null || true; \
		echo "  Staged SBOM files -> $$SBOM_DIR/"; \
	fi; \
	echo ""; \
	\
	echo "=========================================="; \
	echo "Staging Summary (v$$VERSION)"; \
	echo "=========================================="; \
	echo ""; \
	if [ -n "$$STAGED" ]; then \
		echo "Staged platforms:$$STAGED"; \
	else \
		echo "No packages were staged."; \
	fi; \
	if [ -n "$$MISSING" ]; then \
		echo "Missing platforms:$$MISSING"; \
		echo ""; \
		echo "Run deploy-docs-repo on other machines to stage those platforms."; \
		echo "Each run is additive - existing packages are preserved."; \
	fi; \
	echo ""; \
	echo "When all platforms are staged and GitHub access is restored:"; \
	echo "  cd $$DOCS_REPO"; \
	echo "  git add repo/"; \
	echo "  git commit -m 'Release sysmanage-agent v$$VERSION'"; \
	echo "  git push"

# Full release pipeline with interactive confirmation
release-local:
	@echo "=================================================="
	@echo "SysManage Agent - Local Release Pipeline"
	@echo "=================================================="
	@echo ""
	@set -e; \
	if [ -n "$$VERSION" ]; then \
		echo "Using VERSION from environment: $$VERSION"; \
	else \
		VERSION=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); \
		if [ -z "$$VERSION" ]; then \
			VERSION="0.1.0"; \
			echo "No git tags found, using default version: $$VERSION"; \
		else \
			echo "Using version from git tag: $$VERSION"; \
		fi; \
	fi; \
	echo "Version: $$VERSION"; \
	echo ""; \
	\
	OS_TYPE=$$(uname -s); \
	echo "Detected OS: $$OS_TYPE"; \
	echo ""; \
	echo "This will run the release pipeline for the current platform."; \
	echo "Each step requires confirmation before proceeding."; \
	echo ""; \
	\
	echo "--- Step 1: Build packages for current platform ---"; \
	case "$$OS_TYPE" in \
		Linux) \
			if [ -f /etc/os-release ] && grep -qE "^ID=\"?(opensuse|sles)" /etc/os-release 2>/dev/null; then \
				BUILD_TARGET="installer-rpm"; \
			elif [ -f /etc/redhat-release ]; then \
				BUILD_TARGET="installer-rpm"; \
			else \
				BUILD_TARGET="installer-deb"; \
			fi; \
			;; \
		Darwin) \
			BUILD_TARGET="installer"; \
			;; \
		FreeBSD) \
			BUILD_TARGET="installer-freebsd"; \
			;; \
		NetBSD) \
			BUILD_TARGET="installer-netbsd"; \
			;; \
		OpenBSD) \
			BUILD_TARGET="installer-openbsd"; \
			;; \
		MINGW*|MSYS*) \
			BUILD_TARGET="installer-msi-all"; \
			;; \
		*) \
			echo "WARNING: Unknown OS $$OS_TYPE, defaulting to installer-deb"; \
			BUILD_TARGET="installer-deb"; \
			;; \
	esac; \
	printf "Build packages with 'make $$BUILD_TARGET'? [y/N] "; \
	read REPLY; \
	case "$$REPLY" in \
		[Yy]*) \
			export VERSION; \
			$(MAKE) $$BUILD_TARGET; \
			;; \
		*) echo "Skipped."; ;; \
	esac; \
	echo ""; \
	\
	echo "--- Step 2: Generate SBOM ---"; \
	printf "Generate SBOM with 'make sbom'? [y/N] "; \
	read REPLY; \
	case "$$REPLY" in \
		[Yy]*) $(MAKE) sbom; ;; \
		*) echo "Skipped."; ;; \
	esac; \
	echo ""; \
	\
	echo "--- Step 3: Generate checksums ---"; \
	printf "Generate checksums with 'make checksums'? [y/N] "; \
	read REPLY; \
	case "$$REPLY" in \
		[Yy]*) $(MAKE) checksums; ;; \
		*) echo "Skipped."; ;; \
	esac; \
	echo ""; \
	\
	echo "--- Step 4: Generate release notes ---"; \
	printf "Generate release notes with 'make release-notes'? [y/N] "; \
	read REPLY; \
	case "$$REPLY" in \
		[Yy]*) export VERSION; $(MAKE) release-notes; ;; \
		*) echo "Skipped."; ;; \
	esac; \
	echo ""; \
	\
	echo "--- Step 5: Stage to docs repo ---"; \
	printf "Stage packages to sysmanage-docs with 'make deploy-docs-repo'? [y/N] "; \
	read REPLY; \
	case "$$REPLY" in \
		[Yy]*) export VERSION; $(MAKE) deploy-docs-repo; ;; \
		*) echo "Skipped."; ;; \
	esac; \
	echo ""; \
	\
	if [ "$$OS_TYPE" = "Linux" ]; then \
		echo "--- Step 6: Deploy to Launchpad ---"; \
		printf "Upload to Launchpad PPA with 'make deploy-launchpad'? [y/N] "; \
		read REPLY; \
		case "$$REPLY" in \
			[Yy]*) export VERSION; $(MAKE) deploy-launchpad; ;; \
			*) echo "Skipped."; ;; \
		esac; \
		echo ""; \
		\
		echo "--- Step 7: Deploy to OBS ---"; \
		printf "Upload to OBS with 'make deploy-obs'? [y/N] "; \
		read REPLY; \
		case "$$REPLY" in \
			[Yy]*) export VERSION; $(MAKE) deploy-obs; ;; \
			*) echo "Skipped."; ;; \
		esac; \
		echo ""; \
		\
		echo "--- Step 8: Deploy to COPR ---"; \
		printf "Upload to COPR with 'make deploy-copr'? [y/N] "; \
		read REPLY; \
		case "$$REPLY" in \
			[Yy]*) export VERSION; $(MAKE) deploy-copr; ;; \
			*) echo "Skipped."; ;; \
		esac; \
		echo ""; \
		\
		echo "--- Step 9: Deploy to Snap Store ---"; \
		printf "Publish snap with 'make deploy-snap'? [y/N] "; \
		read REPLY; \
		case "$$REPLY" in \
			[Yy]*) export VERSION; $(MAKE) deploy-snap; ;; \
			*) echo "Skipped."; ;; \
		esac; \
		echo ""; \
		\
		echo "--- Step 10: Build Alpine packages (requires Docker) ---"; \
		if command -v docker >/dev/null 2>&1; then \
			printf "Build Alpine .apk packages with 'make installer-alpine'? [y/N] "; \
			read REPLY; \
			case "$$REPLY" in \
				[Yy]*) export VERSION; $(MAKE) installer-alpine; ;; \
				*) echo "Skipped."; ;; \
			esac; \
		else \
			echo "  Docker not found, skipping Alpine packages."; \
		fi; \
		echo ""; \
		\
		echo "--- Step 11: Build Flatpak package ---"; \
		if command -v flatpak-builder >/dev/null 2>&1; then \
			printf "Build Flatpak with 'make flatpak'? [y/N] "; \
			read REPLY; \
			case "$$REPLY" in \
				[Yy]*) export VERSION; $(MAKE) flatpak; ;; \
				*) echo "Skipped."; ;; \
			esac; \
		else \
			echo "  flatpak-builder not found, skipping Flatpak package."; \
		fi; \
		echo ""; \
	else \
		echo "(Steps 6-11 skipped: Linux-only deploy targets)"; \
		echo ""; \
	fi; \
	\
	echo "=========================================="; \
	echo "Release pipeline complete for v$$VERSION"; \
	echo "=========================================="; \
	echo ""; \
	echo "Summary:"; \
	echo "  Platform: $$OS_TYPE"; \
	echo "  Version:  $$VERSION"; \
	echo ""; \
	echo "Next steps:"; \
	echo "  - Run 'make release-local' on other machines for additional platforms"; \
	echo "  - When all platforms are done, commit and push sysmanage-docs"

# One command to FIX a failing i18n gate, in the order that actually works.
# The check side is already composed by `make lint`; this is the other half,
# and the ordering used to live only in someone's head.  --requeue is the step
# that was missing from every written instruction: `make translate` only acts
# on "[TODO] " values, so a STALE or English-identical value has to be re-marked
# BEFORE translating or the run has nothing to do and the gate stays red.
# Source hashes are recorded by the translate run itself, so there is no
# separate baseline step (see scripts/i18n_hashes.py).
# THE one command to run when any i18n gate fails.  It exists because the
# underlying steps have a mandatory order that is easy to get wrong: translate
# only fills EMPTY msgstr, so new strings must be extracted and merged FIRST or
# it silently does nothing; and .mo must be recompiled AFTER, or the runtime
# keeps serving the previous translations.  Every failing gate now names this
# target instead of printing the five steps and trusting you to sequence them.
i18n-fix: setup-venv
	@echo "=== i18n fix: extract -> merge -> requeue -> translate -> compile -> verify ==="
	@$(MAKE) --no-print-directory i18n-extract
	@$(MAKE) --no-print-directory i18n-merge
	@$(PYTHON) scripts/i18n_strict.py --requeue
	@$(MAKE) --no-print-directory translate SERVICE=$(SERVICE)
	@$(MAKE) --no-print-directory i18n-compile
	@$(MAKE) --no-print-directory i18n-validate
	@$(MAKE) --no-print-directory i18n-strict
	@echo "[OK] i18n gate green"

# Burn down the markup baseline: requeue the broken values, refill them from
# the translation service, drop what is now clean, then re-verify.  NOT part of
# `make lint` on purpose -- it needs the GPU service (so it cannot run in CI),
# it REWRITES translations, and model output varies run to run.  Detection is
# automatic; fixing is a deliberate act.
i18n-markup-fix: setup-venv
	@echo "=== i18n markup fix: requeue -> translate -> prune -> verify ==="
	@$(PYTHON) scripts/i18n_check_markup.py --requeue
	@$(MAKE) --no-print-directory translate SERVICE=$(SERVICE)
	@$(PYTHON) scripts/i18n_check_markup.py --prune
	@$(MAKE) --no-print-directory i18n-markup
	@echo "[OK] i18n markup gate green"

# ---------------------------------------------------------------------------
# Supply-chain and backdoor defenses (ROADMAP 28.28).  The targets live in
# supply-chain.mk, which is identical in all four repositories (synced from
# sysmanage); these are the per-repository settings it reads.
# ---------------------------------------------------------------------------
SUPPLY_PY := $(PYTHON)
SUPPLY_SEMGREP := $(SEMGREP)
ifeq ($(OS),Windows_NT)
SUPPLY_SEMGREP_DEP :=
else
SUPPLY_SEMGREP_DEP := .semgrep-venv
endif
SUPPLY_DEPTRY_ARGS := . --known-first-party src,main --config deptry.toml \
	--extend-exclude "installer|packaging|scripts|parity|docs|sbom|htmlcov|logs" \
	--requirements-files requirements-prod.txt
SUPPLY_VULTURE_ARGS := src main.py --min-confidence 80 \
	--exclude src/security/pqnative/vendor
SUPPLY_MYPY_ARGS := src main.py --python-executable $(PYTHON) --python-version 3.11 --ignore-missing-imports
# At zero, so a new finding fails: vulture (2026-12-23), osv and deptry
# (2026-12-25; deptry's reviewed exceptions are in deptry.toml).
SUPPLY_GATING := vulture osv deptry
# What this repository ships, locked: lint-osv-shipped (gating) scans these.
SUPPLY_OSV_LOCKFILES := requirements-lock.txt
include supply-chain.mk
# deptry reads requirements-prod.txt, which is generated (and git-ignored),
# so a fresh checkout such as CI's has none: make it first.
analyze-deptry: requirements-prod.txt
requirements-prod.txt: requirements.txt scripts/update-requirements-prod.py
	@$(PYTHON_CMD) scripts/update-requirements-prod.py > /dev/null

# Hash-pinned runtime dependencies (ROADMAP 28.28, 2026-12-20).
# requirements-prod.txt (the minimum-version source list, from requirements.txt)
# is locked into requirements-lock.txt: one version per dependency for every
# platform the releases build for, each file's SHA-256 and SHA-512.  Run
# lock-requirements after changing requirements.txt and review the diff;
# lint-requirements-lock (in `make lint` and the release's gate) fails when
# the lock no longer matches the source list.  The tool venv and the
# downloaded files live in ~/.cache/sysmanage-lock, never /tmp.
# LOCK_ARGS=--keep: a dependency added or removed, every other project
# left at its locked version.
lock-requirements:
	@$(PYTHON_CMD) scripts/update-requirements-prod.py >/dev/null
	@$(PYTHON_CMD) scripts/requirements_lock.py lock $(LOCK_ARGS)

lint-requirements-lock:
	@$(PYTHON_CMD) scripts/update-requirements-prod.py >/dev/null
	@$(PYTHON_CMD) scripts/requirements_lock.py check

.PHONY: lock-requirements lint-requirements-lock

# Cognitive complexity at 15 (SonarQube's python:S3776 threshold) for every
# Python function outside tests, Cython engines included: refactor, never
# suppress (ROADMAP 28.34).  scripts/check_cognitive_complexity.py is shared
# from sysmanage (sync_supply_chain_tooling.py).
lint-complexity:
	@$(PYTHON) scripts/check_cognitive_complexity.py src scripts installer main.py

# This codebase's own semgrep rules (ROADMAP 28.7; shared from sysmanage),
# gating in `lint` and in CI (supply-chain.yml).  A finding is fixed, or
# suppressed on its line with the reason: # nosemgrep: <rule-id> -- <why>.
lint-codebase-rules: $(SUPPLY_SEMGREP_DEP)
	@$(PYTHON) scripts/run_codebase_rules.py --semgrep $(SUPPLY_SEMGREP)
