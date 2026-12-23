# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# Supply-chain and backdoor defenses (ROADMAP 28.28): the same make targets in
# all four repositories.  This file is synced from sysmanage by
# scripts/sync_supply_chain_tooling.py; only its license header differs.
# Everything here is git-free (the file lists come from walking the tree with
# the .gitignore rules applied).
#
# The including Makefile sets these BEFORE `include supply-chain.mk`:
#   SUPPLY_PY            python for the stdlib-only scripts
#   SUPPLY_SEMGREP       semgrep binary for the backdoor rules
#   SUPPLY_SEMGREP_DEP   make prerequisite that builds it (may be empty)
#   SUPPLY_DEPTRY_ARGS   paths and flags for deptry
#   SUPPLY_VULTURE_ARGS  paths and flags for vulture
#   SUPPLY_MYPY_ARGS     paths and flags for mypy (empty = skipped)
#   SUPPLY_GATING        analyzers already at zero, which now fail on a
#                        finding: any of osv deptry vulture mypy (may be empty)
#   SUPPLY_OSV_LOCKFILES the lockfiles of what this repository SHIPS (the
#                        hash-locked runtime requirements, the frontend's
#                        package-lock.json); empty = nothing shipped to scan
#
# Gating:   lint-hidden-chars, lint-opaque-content, lint-security-matrix, lint-harden-runner,
#           lint-malware-self-match (in `make lint`), lint-backdoor (in the semgrep security run),
#           lint-workflows, lint-osv-shipped.
# Advisory: analyze-osv, analyze-deptry, analyze-vulture, analyze-types --
#           they print a finding count and exit 0 until each is worked down;
#           then the repository lists it in SUPPLY_GATING and it gates.
#           analyze-types gates as a per-file ratchet wherever the repository
#           commits a mypy-baseline.txt (make types-baseline writes it).

SUPPLY_TOOLS = $(SUPPLY_PY) scripts/supply_chain_tools.py
supply_mode = $(if $(filter $(1),$(SUPPLY_GATING)),,--advisory)

.PHONY: lint-supply-chain lint-hidden-chars lint-opaque-content lint-workflows lint-osv-shipped \
	lint-harden-runner \
	lint-backdoor lint-security-matrix lint-malware-self-match analyze-supply-chain analyze-osv analyze-deptry \
	analyze-vulture analyze-types types-baseline

# Every gating supply-chain check in one go.
lint-supply-chain: lint-hidden-chars lint-opaque-content lint-workflows lint-backdoor \
	lint-security-matrix lint-malware-self-match lint-osv-shipped lint-harden-runner

# Trojan Source: bidi controls, invisible characters, look-alike letters.
# Exceptions: supply-chain-hidden-allow.txt (each with a reason).
lint-hidden-chars:
	@$(SUPPLY_PY) scripts/check_hidden_chars.py

# Binaries, long base64, high-entropy strings and minified files.
# Exceptions: supply-chain-opaque-allow.txt (each with a reason).
lint-opaque-content:
	@$(SUPPLY_PY) scripts/check_opaque_content.py

# No file may be a finding for the SysManage malware rule feed: every host
# holding a copy of this repository would report it.  No allowlist: a match
# is fixed in the file (a test sample joined at run time, a rule indicator
# written with an escape), never excluded.
lint-malware-self-match:
	@$(SUPPLY_PY) scripts/check_malware_self_match.py

# zizmor + actionlint over every workflow (pinned, sha256-verified tools).
lint-workflows:
	@$(SUPPLY_TOOLS) lint-workflows

# Every GitHub-hosted Linux job starts with StepSecurity Harden-Runner, which
# records (audit) or refuses (block) its outbound calls.  Exceptions:
# supply-chain-harden-runner-skip.txt (each with a reason).
lint-harden-runner:
	@$(SUPPLY_PY) scripts/check_harden_runner.py

# The security checks are the same in all four repositories (ROADMAP 28.31):
# every difference is declared in scripts/ci_security_matrix.py with its
# reason, and ci-security-matrix.txt is current.  With the siblings checked
# out it compares all four; alone it compares this repository with its column.
lint-security-matrix:
	@$(SUPPLY_PY) scripts/ci_security_matrix.py --check

# The backdoor Semgrep rules (.semgrep/backdoor.yml) over every file.
lint-backdoor: $(SUPPLY_SEMGREP_DEP)
	@$(SUPPLY_PY) scripts/run_backdoor_rules.py --semgrep $(SUPPLY_SEMGREP)

analyze-supply-chain: analyze-osv analyze-deptry analyze-vulture analyze-types

# Known vulnerabilities in what the repository ships (ROADMAP 28.6): OSV.dev
# over the exact versions of SUPPLY_OSV_LOCKFILES, GATING.  An advisory with
# no fix is accepted only in osv-scanner.toml ([[IgnoredVulns]] with a reason
# and an effectiveUntil date, so it comes back).  analyze-osv below scans every
# requirements file, dev tools and >= ranges included, and stays a count.
lint-osv-shipped:
	@if [ -z "$(strip $(SUPPLY_OSV_LOCKFILES))" ]; then \
		echo "lint-osv-shipped: this repository ships no locked dependencies"; \
	else \
		$(SUPPLY_TOOLS) run osv-scanner scan source --config osv-scanner.toml \
			$(foreach f,$(SUPPLY_OSV_LOCKFILES),-L $(f)); \
	fi

# Known vulnerabilities in the lockfiles and requirements files (OSV.dev).
analyze-osv:
	@$(SUPPLY_TOOLS) $(call supply_mode,osv) osv

# Imported-but-undeclared, declared-but-unused and transitive dependencies.
analyze-deptry:
	@$(SUPPLY_TOOLS) $(call supply_mode,deptry) deptry $(SUPPLY_DEPTRY_ARGS)

# Dead code: an unused function is also a place to hide one.
analyze-vulture:
	@$(SUPPLY_TOOLS) $(call supply_mode,vulture) vulture $(SUPPLY_VULTURE_ARGS)

# Type errors (ROADMAP 28.28: a ratchet, not a big-bang fix).  With a
# mypy-baseline.txt in the repository it GATES: no file may have more errors
# than its line there (scripts/type_ratchet.py); types-baseline rewrites it
# after errors are fixed.  Without one it is a count, or a zero gate when mypy
# is in SUPPLY_GATING.
SUPPLY_MYPY_BASELINE := $(wildcard mypy-baseline.txt)

analyze-types:
ifeq ($(strip $(SUPPLY_MYPY_ARGS)),)
	@echo "analyze-types: no mypy target configured for this repository"
else ifneq ($(SUPPLY_MYPY_BASELINE),)
	@$(SUPPLY_PY) scripts/type_ratchet.py check -- $(SUPPLY_MYPY_ARGS)
else
	@$(SUPPLY_TOOLS) $(call supply_mode,mypy) mypy $(SUPPLY_MYPY_ARGS)
endif

types-baseline:
ifeq ($(strip $(SUPPLY_MYPY_ARGS)),)
	@echo "types-baseline: no mypy target configured for this repository"
else
	@$(SUPPLY_PY) scripts/type_ratchet.py update -- $(SUPPLY_MYPY_ARGS)
endif
