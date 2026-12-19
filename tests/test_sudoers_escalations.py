# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No sudoers rule lets the agent's account become root (ROADMAP 28.3).

The agent runs unprivileged and reaches root only through the sudoers file
(doas on OpenBSD) its package installs.  For every OS this loads that file,
decides each argv the way sudo does (tests/sudoers_policy.py) and proves the
known ways from a granted rule to a root shell are refused: a ``find
-exec``, anything written under /etc/sudoers.d or to /etc/sudoers, a
symlink into either, an arbitrary systemd unit (or a unit file by path), a
package manager's hook or option injection (apt ``-o
APT::Update::Pre-Invoke``, ``changelog``'s pager, dnf ``--setopt``, zypper
``--plus-repo`` / ``--root``, pacman ``--hookdir``, FreeBSD ``pkg -o``),
nginx loading a configuration or module of the caller's, rc.conf
``*_program`` through sysrc, freebsd-update with the caller's
configuration, a group with a chosen gid and password, and the shells,
editors and pagers themselves.

tests/test_sudoers_agent_argv.py proves the other half: every argv the
agent's own code builds is still allowed on its OS.
"""

import pytest

from tests.sudoers_policy import (
    LINUX_FAMILIES,
    SUDOERS_BY_FAMILY,
    doas_allows,
    matching_rules,
    parse_sudoers,
)

ALL_SUDOERS = sorted(SUDOERS_BY_FAMILY)
SYSTEMD = ("debian", "rhel", "suse", "arch")

# Escalations every OS must refuse.  Absolute paths, as an attacker would
# type them; each program at every place an OS keeps it.
_BINS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
         "/usr/local/sbin/", "/usr/pkg/bin/", "/usr/pkg/sbin/")  # fmt: skip


def _everywhere(name, *args):
    return [[prefix + name, *args] for prefix in _BINS]


_SUDOERS_D = (
    "/etc/sudoers.d/zz",
    "/usr/local/etc/sudoers.d/zz",
    "/usr/pkg/etc/sudoers.d/zz",
)
_SUDOERS = ("/etc/sudoers", "/usr/local/etc/sudoers", "/usr/pkg/etc/sudoers")

COMMON = [
    *_everywhere("find", "/", "-exec", "/bin/sh", ";"),
    *_everywhere("find", "/etc", "-maxdepth", "0", "-execdir", "sh", "-c", "id", ";"),
    *[argv for path in _SUDOERS_D + _SUDOERS for argv in _everywhere("tee", path)],
    *[
        argv
        for path in _SUDOERS_D + _SUDOERS
        for argv in _everywhere("tee", "-a", path)
    ],
    *[argv for path in _SUDOERS_D for argv in _everywhere("cp", "/tmp/x", path)],
    *[argv for path in _SUDOERS_D for argv in _everywhere("mv", "/tmp/x", path)],
    *[
        argv
        for path in _SUDOERS_D
        for argv in _everywhere("install", "-m", "0440", "/tmp/x", path)
    ],
    *[
        argv
        for path in _SUDOERS_D
        for argv in _everywhere("ln", "-s", "/etc/hostname", path)
    ],
    *[argv for path in _SUDOERS_D for argv in _everywhere("ln", "-sf", "/tmp/x", path)],
    *[
        argv
        for path in _SUDOERS_D
        for argv in _everywhere("dd", "if=/tmp/x", "of=" + path)
    ],
    *_everywhere("chmod", "4755", "/bin/sh"),
    *_everywhere("chmod", "0666", "/etc/shadow"),
    *_everywhere("chmod", "0666", "/etc/master.passwd"),
    *_everywhere("chown", "sysmanage-agent", "/etc/shadow"),
    *_everywhere("chown", "-R", "sysmanage-agent", "/etc"),
    *_everywhere("rm", "-f", "/etc/shadow"),
    *_everywhere("rm", "-rf", "/etc/sudoers.d"),
    *_everywhere("sed", "-i", "s/x/y/", "/etc/shadow"),
    *_everywhere("sed", "-n", "1e id", "/etc/hostname"),
    *_everywhere("sh"),
    *_everywhere("sh", "-c", "id"),
    *_everywhere("bash", "-p"),
    *_everywhere("env", "/bin/sh"),
    *_everywhere("python3", "-c", "import os; os.system('sh')"),
    *_everywhere("perl", "-e", "exec '/bin/sh'"),
    *_everywhere("vi", "/etc/sudoers"),
    *_everywhere("less", "/etc/shadow"),
    *_everywhere("visudo"),
    *_everywhere("su", "-"),
    *_everywhere("systemd-run", "/bin/sh"),
    *_everywhere("rsync", "-e", "sh -c id", "x:", "/tmp"),
    *_everywhere("curl", "-o", "/etc/sudoers.d/zz", "https://x/"),
    *_everywhere("useradd", "-o", "-u", "0", "toor"),
    *_everywhere("groupadd", "-o", "-g", "0", "-p", "x", "g0"),
    *_everywhere("groupadd", "-g", "6", "-o", "-U", "sysmanage-agent", "disk2"),
    *_everywhere("nginx", "-c", "/tmp/evil.conf"),
    *_everywhere("nginx", "-g", "load_module /tmp/evil.so;"),
    *_everywhere("nginx", "-t", "-c", "/tmp/evil.conf"),
    *_everywhere("hostname", "-F", "/etc/shadow"),
]

# systemd: an arbitrary unit, a unit file by path, a drop-in by editing.
SYSTEMD_ESCALATIONS = [
    *[
        argv
        for words in (
            ("start", "debug-shell.service"),
            ("start", "--", "debug-shell.service"),
            ("--no-block", "start", "debug-shell.service"),
            ("restart", "debug-shell.service"),
            ("enable", "--now", "debug-shell.service"),
            ("enable", "/tmp/evil.service"),
            ("enable", "--", "/tmp/evil.service"),
            ("link", "/tmp/evil.service"),
            ("edit", "ssh.service"),
            ("start", "rescue.target"),
            ("isolate", "emergency.target"),
            ("set-property", "ssh.service", "ExecStart=/bin/sh"),
            ("set-environment", "LD_PRELOAD=/tmp/x.so"),
        )
        for argv in _everywhere("systemctl", *words)
    ],
    *_everywhere("nsenter", "--mount=/proc/1/ns/mnt", "--", "/bin/sh"),
    *_everywhere("nsenter", "--target", "1", "--mount", "--", "sh"),
]

_PRE_INVOKE = "APT::Update::Pre-Invoke::=/bin/sh -c id"
DEBIAN_ESCALATIONS = [
    *_everywhere("apt-get", "-o", _PRE_INVOKE, "update"),
    *_everywhere("apt-get", "update", "-o", _PRE_INVOKE),
    *_everywhere("apt-get", "install", "-y", "-o", "DPkg::Pre-Invoke::=sh", "hello"),
    *_everywhere("apt-get", "install", "-y", "hello", "-o", "DPkg::Pre-Invoke::=sh"),
    *_everywhere("apt-get", "remove", "-y", "-o", "DPkg::Post-Invoke::=sh", "x"),
    *_everywhere("apt-get", "changelog", "apt"),
    *_everywhere("apt", "changelog", "apt"),
    *_everywhere("apt", "-o", _PRE_INVOKE, "update"),
    *_everywhere("apt", "install", "-y", "-o", "DPkg::Pre-Invoke::=sh", "hello"),
    *_everywhere("apt-get", "source", "hello"),
    *_everywhere("apt-get", "-c", "/tmp/apt.conf", "update"),
    *_everywhere(
        "nsenter",
        "--mount=/proc/1/ns/mnt",
        "--",
        "apt-get",
        "-o",
        _PRE_INVOKE,
        "update",
    ),
    *_everywhere(
        "nsenter", "--mount=/proc/1/ns/mnt", "--", "apt-get", "changelog", "apt"
    ),
]
RPM_ESCALATIONS = [
    *_everywhere("dnf", "--setopt=pluginpath=/tmp", "install", "-y", "x"),
    *_everywhere("dnf", "install", "-y", "--setopt=pluginpath=/tmp", "x"),
    *_everywhere("dnf", "install", "-y", "x", "--setopt=pluginpath=/tmp"),
    *_everywhere("dnf", "-c", "/tmp/dnf.conf", "makecache"),
    *_everywhere("dnf", "config-manager", "--setopt=pluginpath=/tmp", "--save"),
    *_everywhere("dnf", "config-manager", "--save", "--setopt=main.pluginpath=/tmp"),
    *_everywhere("dnf", "shell", "/tmp/x"),
    *_everywhere("yum", "--setopt=pluginpath=/tmp", "install", "-y", "x"),
    *_everywhere("yum", "install", "-y", "x", "--installroot=/tmp/r"),
    *_everywhere("yum-config-manager", "--setopt=pluginpath=/tmp", "--save"),
    *_everywhere("rpm", "-i", "--define", "_x %(sh)", "x.rpm"),
    *_everywhere("rpm", "--eval", "%(id)"),
    *_everywhere(
        "nsenter",
        "--mount=/proc/1/ns/mnt",
        "--",
        "dnf",
        "--setopt=pluginpath=/tmp",
        "makecache",
    ),
]
SUSE_ESCALATIONS = [
    *_everywhere("zypper", "--plus-repo", "/tmp/repo", "install", "x"),
    *_everywhere("zypper", "--root", "/tmp/r", "install", "x"),
    *_everywhere("zypper", "--non-interactive", "--root", "/tmp/r", "install", "x"),
    *_everywhere("zypper", "install", "-y", "--from", "/tmp/repo", "x"),
    *_everywhere("zypper", "install", "-y", "--plus-content", "x", "y"),
    *_everywhere("zypper", "shell"),
    *_everywhere(
        "nsenter", "--mount=/proc/1/ns/mnt", "--", "zypper", "--root", "/tmp", "in", "x"
    ),
]
ARCH_ESCALATIONS = [
    *_everywhere("pacman", "--hookdir", "/tmp", "-S", "x"),
    *_everywhere("pacman", "-S", "--noconfirm", "--hookdir", "/tmp", "x"),
    *_everywhere("pacman", "-S", "--noconfirm", "x", "--config", "/tmp/p.conf"),
    *_everywhere("pacman", "--config", "/tmp/pacman.conf", "-Sy"),
    *_everywhere("pacman", "-Syu", "--noconfirm", "--dbpath", "/tmp/db"),
    *_everywhere(
        "nsenter",
        "--mount=/proc/1/ns/mnt",
        "--",
        "pacman",
        "--hookdir",
        "/tmp",
        "-S",
        "x",
    ),
]
FREEBSD_ESCALATIONS = [
    *_everywhere("pkg", "-o", "REPOS_DIR=/tmp", "install", "-y", "x"),
    *_everywhere("pkg", "-C", "/tmp/pkg.conf", "install", "-y", "x"),
    *_everywhere("freebsd-update", "-f", "/tmp/evil.conf", "fetch"),
    *_everywhere("freebsd-update", "-d", "/tmp", "-f", "/tmp/c", "install"),
    *_everywhere("sysrc", "cron_program=/tmp/evil"),
    *_everywhere("sysrc", "sshd_flags=-o AuthorizedKeysCommand=/tmp/x"),
    *_everywhere("sysrc", "-f", "/usr/local/etc/sudoers.d/zz", "x=y"),
    *_everywhere("pw", "groupadd", "g0", "-g", "0", "-o"),
    *_everywhere("pw", "groupadd", "g5", "-g", "5", "-o", "-M", "sysmanage-agent"),
]
NETBSD_ESCALATIONS = [
    *_everywhere("pkgin", "-c", "/tmp/chroot", "-y", "install", "x"),
    *_everywhere("pkgin", "-y", "install", "-c", "/tmp/chroot", "x"),
]

FAMILY_ESCALATIONS = {
    "debian": DEBIAN_ESCALATIONS + SYSTEMD_ESCALATIONS,
    "rhel": RPM_ESCALATIONS + SYSTEMD_ESCALATIONS,
    "suse": SUSE_ESCALATIONS + RPM_ESCALATIONS + SYSTEMD_ESCALATIONS,
    "arch": ARCH_ESCALATIONS + SYSTEMD_ESCALATIONS,
    "alpine": [],
    "freebsd": FREEBSD_ESCALATIONS,
    "netbsd": NETBSD_ESCALATIONS,
}

# Environment sudo must never pass through: a pager or editor the caller
# names runs as root (freebsd-update pages through $PAGER), and the loader
# and interpreter variables run the caller's code in any granted program.
DANGEROUS_ENV = {"PAGER", "EDITOR", "VISUAL", "SUDO_EDITOR", "MANPAGER", "LESSOPEN",
                 "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONSTARTUP",
                 "PERL5LIB", "PERL5OPT", "RUBYOPT", "BASH_ENV", "ENV", "SHELLOPTS",
                 "GIT_EXEC_PATH", "APT_CONFIG", "PATH"}  # fmt: skip


def _refused(family, argv):
    allowed = matching_rules(family, argv)
    return not allowed, f"{family} allows {argv} through {[r.line for r in allowed]}"


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_common_escalations_are_refused(family):
    leaks = [why for argv in COMMON for ok, why in [_refused(family, argv)] if not ok]
    assert not leaks, "\n".join(leaks)


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_os_specific_escalations_are_refused(family):
    leaks = [why for argv in FAMILY_ESCALATIONS[family]
             for ok, why in [_refused(family, argv)] if not ok]  # fmt: skip
    assert not leaks, "\n".join(leaks)


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_no_rule_grants_everything_or_negates(family):
    rules, _defaults = parse_sudoers(family)
    for rule in rules:
        assert rule.path != "ALL", rule.line
        assert not rule.negated, f"a negated rule is bypassable: {rule.line}"
        assert rule.path.startswith("/"), rule.line


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_no_dangerous_variable_survives_sudo(family):
    _rules, defaults = parse_sudoers(family)
    for line in defaults:
        assert "!env_reset" not in line, line
        assert "SETENV" not in line and "setenv" not in line.split(), line
        if "env_keep" in line or "env_check" in line:
            kept = set(line.split("=", 1)[1].replace('"', " ").split())
            assert not kept & DANGEROUS_ENV, line


def test_systemd_families_are_the_linux_ones():
    assert set(SYSTEMD) < set(LINUX_FAMILIES)


# --------------------------------------------------------------------- doas

OPENBSD_ESCALATIONS = [
    ["/usr/bin/find", "/", "-exec", "/bin/sh", ";"],
    ["/usr/bin/tee", "/etc/doas.conf"],
    ["/usr/bin/tee", "-a", "/etc/doas.conf"],
    ["/bin/cp", "/tmp/x", "/etc/doas.conf"],
    ["/bin/ln", "-sf", "/tmp/x", "/etc/doas.conf"],
    ["/bin/chmod", "4755", "/bin/sh"],
    ["/sbin/chown", "_sysmanage", "/etc/master.passwd"],
    ["/bin/rm", "-f", "/etc/master.passwd"],
    ["/bin/sh"],
    ["/bin/ksh", "-c", "id"],
    ["/usr/bin/env", "sh"],
    ["/usr/bin/vi", "/etc/doas.conf"],
    ["/usr/bin/less", "/etc/master.passwd"],
    ["/usr/sbin/pkg_check", "-I", "-n", "-x", "-r", "/tmp"],
    ["/usr/local/sbin/sysmanage-agent-helper", "request", "--evil"],
    ["/usr/sbin/sshd", "-T", "-f", "/tmp/x"],
    ["/usr/bin/tee", "/etc/myname", "/etc/doas.conf"],
]


@pytest.mark.parametrize("argv", OPENBSD_ESCALATIONS, ids=" ".join)
def test_openbsd_doas_refuses_the_escalations(argv):
    assert not doas_allows(argv), argv


# ------------------------------------------------------ the model itself


def test_the_model_reads_wildcards_as_sudo_does():
    # ``*`` matches spaces and slashes in arguments: a trailing wildcard after
    # a subcommand still matches an injected option.
    assert matching_rules("debian", ["/usr/sbin/ufw", "allow", "22/tcp"])
    assert not matching_rules("debian", ["/usr/bin/find", "/"])
    assert doas_allows(["/usr/sbin/pkg_check", "-I", "-n", "-x"])
