# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Post-quantum key exchange under a system-wide crypto policy (ROADMAP 28.18).

RHEL 9 and its rebuilds, Amazon Linux 2023 and other Red Hat-family systems
choose the TLS key exchange groups system-wide (crypto-policies), and their
DEFAULT policy offers no ML-KEM group even though their OpenSSL 3.5 has it:
the agent's connection to the server stayed classical (found on Rocky 9,
2026-12-06).  Even a bundled Python obeys it, as it reads the system's
openssl.cnf.

Decided 2026-12-06 (Bryan, option 1): the agent adds ML-KEM to the policy for
its OWN connections only.  It writes a private copy of the system OpenSSL
configuration whose crypto-policy include points at a copy of the policy with
X25519MLKEM768 put first, and points OPENSSL_CONF at it for this process.
Every other setting the administrator's policy makes (protocols, ciphers,
signature algorithms, the other groups) is kept as it is, and nothing else on
the host changes.  Left alone:

- a host in FIPS mode -- its policy is a compliance requirement -- unless
  the agent's configuration says otherwise (``security:`` /
  ``post_quantum_in_fips: true``, Bryan 2026-12-10).  ML-KEM is in no
  FIPS 140-3 validated module yet, so with it the agent's connection to the
  server is outside the FIPS boundary; the agent warns on every connection
  (communication/tls_report.py).  The file is read here with the standard
  library, as this runs before anything else of the agent's;
- a policy that already offers an ML-KEM group (Fedora 43, DEFAULT:PQ);
- an OPENSSL_CONF the operator set themselves;
- a system with no crypto-policies, or a layout this does not recognize.

OpenSSL reads its configuration once, when the process first loads it --
and Python's own start-up (hashlib) already has.  So the first call writes
the files and re-executes the agent with OPENSSL_CONF set; the second call,
in the new process, loads that configuration and then takes OPENSSL_CONF out
of the environment again, so the programs the agent runs (dnf, curl, ...)
keep the system policy.  main.py calls it before importing anything else of
the agent's; standard library only.
"""

import os
import sys
import tempfile

POLICY = "/etc/crypto-policies/back-ends/opensslcnf.config"
SYSTEM_CONFIGS = ("/etc/pki/tls/openssl.cnf", "/etc/ssl/openssl.cnf")
FIPS_FLAG = "/proc/sys/crypto/fips_enabled"
STATE_DIRS = ("/var/lib/sysmanage-agent/tls",)
# The agent's configuration, in core/config.py's order (system file first).
AGENT_CONFIGS = ("/etc/sysmanage-agent.yaml", "./sysmanage-agent.yaml")
FIPS_OVERRIDE_KEY = "post_quantum_in_fips"
# Its own key-share tuple ahead of the policy's groups; "?" lets an OpenSSL
# that does not know the name skip it rather than refuse the configuration.
PQ_TUPLE = "*?X25519MLKEM768/"
# Set on the re-executed process: the configuration it is to load.
MARKER = "SYSMANAGE_AGENT_OPENSSL_CONF"


def _read(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def _fips(path: str = FIPS_FLAG) -> bool:
    return (_read(path) or "").strip() == "1"


def _yaml_true(value: str) -> bool:
    value = value.split("#", 1)[0].strip().strip("'\"").lower()
    return value in ("true", "yes", "on", "1")


def fips_override(configs=None) -> bool:
    """Whether the agent's configuration sets ``security.post_quantum_in_fips``.

    Only the first configuration file that exists counts (as in
    core/config.py).  A block-style ``security:`` mapping is what the
    installers write; anything this small reader does not understand counts
    as not set, which keeps the FIPS policy.
    """
    for path in AGENT_CONFIGS if configs is None else configs:
        text = _read(path)
        if text is None:
            continue
        value = _security_setting(text, FIPS_OVERRIDE_KEY)
        return value is not None and _yaml_true(value)
    return False


def _security_setting(text: str, wanted: str):
    """The raw value of ``security.<wanted>`` in a block-style YAML file."""
    in_security = False
    for line in text.splitlines():
        bare = line.split("#", 1)[0].rstrip()
        if not bare.strip():
            continue
        if not line[0].isspace():
            in_security = bare.strip() == "security:"
            continue
        key, sep, value = bare.strip().partition(":")
        if in_security and sep and key.strip() == wanted:
            return value
    return None


def augmented_policy(text: str):
    """The policy with ML-KEM put first, or None if it needs no change."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        name, sep, value = line.partition("=")
        if not sep or name.strip().lower() != "groups":
            continue
        if "mlkem" in value.lower():
            return None
        lines[index] = f"{name.rstrip()} = {PQ_TUPLE}{value.strip()}"
        return "\n".join(lines) + "\n"
    return None  # no Groups line: OpenSSL's own defaults already offer it


def _writable_dir():
    for path in STATE_DIRS:
        try:
            # Holds only this agent's own openssl.cnf: owner only.
            os.makedirs(path, mode=0o700, exist_ok=True)
            if os.access(path, os.W_OK):
                return path
        except OSError:
            continue
    return tempfile.mkdtemp(prefix="sysmanage-agent-tls-")


def _write(path: str, text: str) -> None:
    fresh = f"{path}.new"
    # Created 0600, never wider even for a moment: read by this agent alone
    # (children never see it).
    descriptor = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(fresh, 0o600)  # an older file of that name kept its own mode
    os.replace(fresh, path)


def _load_and_hide(environ) -> str:
    """In the re-executed process: load the configuration now, then keep it
    from the programs this process starts."""
    # Imported here, after OPENSSL_CONF is in place: creating a context makes
    # OpenSSL read its configuration, once for the whole process.
    import ssl  # pylint: disable=import-outside-toplevel

    # The context itself is thrown away; a TLS 1.2 floor anyway, as the
    # agent's real contexts have.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    environ.pop("OPENSSL_CONF", None)
    environ.pop(MARKER, None)
    return "fips-override" if _fips() else "augmented"


def apply(
    environ=None, policy: str = POLICY, configs=SYSTEM_CONFIGS, reexec=None
) -> str:
    """Point this process at the policy plus ML-KEM; returns what it did."""
    environ = os.environ if environ is None else environ
    if not sys.platform.startswith("linux"):
        return "not-linux"
    if environ.get(MARKER) and environ.get(MARKER) == environ.get("OPENSSL_CONF"):
        return _load_and_hide(environ)
    if environ.get("OPENSSL_CONF"):
        return "operator-config"
    policy_text = _read(policy)
    if policy_text is None:
        return "no-policy"
    if _fips() and not fips_override():
        return "fips"
    augmented = augmented_policy(policy_text)
    if augmented is None:
        return "already-post-quantum"
    system = _first_config(configs)
    if system is None:
        return "no-system-config"
    if policy not in system:
        return "unrecognized-config"
    own_config = _write_own(policy, augmented, system)
    if own_config is None:
        return "not-written"
    environ["OPENSSL_CONF"] = own_config
    environ[MARKER] = own_config
    if reexec is None:
        reexec = _reexec
    reexec(environ)
    return "augmented"


def _first_config(configs):
    """The text of the first system OpenSSL configuration that exists."""
    for config in configs:
        system = _read(config)
        if system is not None:
            return system
    return None


def _write_own(policy: str, augmented: str, system: str):
    """Write this agent's policy and configuration; the configuration's path,
    or None when they could not be written."""
    try:
        directory = _writable_dir()
        own_policy = os.path.join(directory, "opensslcnf.config")
        own_config = os.path.join(directory, "openssl.cnf")
        _write(own_policy, augmented)
        _write(own_config, system.replace(policy, own_policy))
    except OSError:
        return None
    return own_config


def _reexec(environ) -> None:
    """Start this program again, same interpreter and arguments, so OpenSSL
    reads OPENSSL_CONF from the beginning (the pid stays the same)."""
    argv = list(getattr(sys, "orig_argv", None) or [sys.executable] + sys.argv)
    # The agent re-running ITSELF: its own interpreter and arguments, and its
    # own environment plus OPENSSL_CONF naming a file this module just wrote
    # where only the agent can write (its state directory, or a private
    # mkdtemp).  Nothing from the network or another user reaches it.
    # nosemgrep: python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args
    os.execve(sys.executable, argv, dict(environ))  # nosec B606
