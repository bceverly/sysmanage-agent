# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Old kernels and unneeded packages, removed safely (ROADMAP 27.8).

``apt autoremove`` is not trusted with kernels.  Debian's list of kernels to
keep is written when a kernel is INSTALLED, so after a reboot into a new
kernel it happily removes the one the host last booted successfully -- the
only fallback if the new one misbehaves, and the one Livepatch may have been
keeping safe.  So:

* the SERVER decides which kernels are protected, from the boot history only
  it holds (a kernel is proven only by a boot that stayed up); the agent adds
  the running kernel and the newest installed one whatever it is told;
* ``plan`` simulates (``apt-get -s``) and reports exactly what would go: the
  packages autoremove would drop and every package of an old kernel, minus
  anything belonging to a protected kernel;
* ``apply`` removes an explicit list -- never a bare ``autoremove`` -- after
  simulating that list and refusing if apt would take anything else with it;
* afterwards every protected kernel must still have its image and initramfs.

Debian and Ubuntu use apt here; every other platform goes through its own
package manager in ``package_cleanup_backends`` with the same rules (2026-12-01:
dnf, zypper, pacman, FreeBSD pkg, NetBSD pkgin, OpenBSD pkg_delete, Homebrew,
the Windows component store).
Results go back as ``package_cleanup_result`` (``run_id`` names the run).
A fleet cleanup policy (S5) may add ``never_remove`` patterns, turn orphan
removal off and ask for the package cache to be cleaned
(``package_cleanup_policy``, ``package_cleanup_caches``); without them the
cleanup plans exactly what it did before.
"""

import asyncio
import logging
import os
import re
import shutil
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate
from src.i18n import _
from src.sysmanage_agent.collection import kernel_state
from src.sysmanage_agent.operations import package_cleanup_backends as backends
from src.sysmanage_agent.operations import package_cleanup_caches as caches
from src.sysmanage_agent.operations import package_cleanup_policy as policies
from src.sysmanage_agent.operations import package_cleanup_snaps as snaps
from src.sysmanage_agent.operations.package_cleanup_policy import Policy

logger = logging.getLogger(__name__)

_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
# "Remv linux-image-6.8.0-139-generic [6.8.0-139.139]" / "Purg ..."
_SIM_LINE = re.compile(r"^(?:Remv|Purg) (\S+)")
# Runs of version characters, in which the "major.minor.patch-abi" a kernel
# package carries in its name is looked for (one character class, so the
# scan stays linear; the shape is checked in plain code, _abi_at).
_VERSION_RUN = re.compile(r"\d[\d.-]*+", re.ASCII)
TIMEOUT = 1800


def _abi_at(run: str) -> Optional[str]:
    """``6.8.0-151`` when ``run`` starts with major.minor.patch-abi."""
    version, dash, rest = run.partition("-")
    parts = version.split(".")
    abi = ""
    for char in rest:
        if not char.isdigit():
            break
        abi += char
    if dash and abi and len(parts) >= 3 and all(p.isdigit() for p in parts[-3:]):
        return ".".join(parts[-3:]) + "-" + abi
    return None


def abi_of(text: str) -> Optional[str]:
    """``6.8.0-151`` from a kernel release or a kernel package's name."""
    for match in _VERSION_RUN.finditer(text or ""):
        found = _abi_at(match.group(0))
        if found:
            return found
    return None


def is_kernel_package(name: str) -> bool:
    """A kernel package, by name: never linux-firmware, linux-libc-dev or a
    meta package (linux-generic), which carry no ABI and keep the newest
    current."""
    name = name or ""
    return (
        name.startswith("linux-")
        and abi_of(name) is not None
        and not name.startswith(("linux-libc-dev", "linux-firmware"))
    )


def simulated_removals(output: str) -> List[str]:
    """Package names an ``apt-get -s`` run would remove, in order."""
    names = []
    for line in (output or "").splitlines():
        match = _SIM_LINE.match(line.strip())
        name = match.group(1).split(":")[0] if match else None
        if name and name not in names:
            names.append(name)
    return names


def protected_abis(releases: Iterable[str]) -> Set[str]:
    """The ABIs of the protected kernels, plus the running and newest
    installed kernels -- kept whatever the server says."""
    found = {abi_of(r) for r in releases or []}
    found.add(abi_of(kernel_state.running_release()))
    installed = kernel_state.installed_releases()
    if installed:
        found.add(abi_of(installed[0]))
    return {a for a in found if a}


def _judge(
    name: str, autoremove: List[str], keep: Set[str]
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """``(removed?, entry)`` for one candidate; entry None when it is
    neither removed nor worth saying why it stays."""
    abi = abi_of(name) if is_kernel_package(name) else None
    if abi and abi in keep:
        return False, {"name": name, "kernel": abi, "reason": "protected"}
    if not abi and backends.agent_needs(name):  # sudo, python3-*, ...
        return False, {"name": name, "kernel": None, "reason": "agent_needs"}
    if abi or name in autoremove:
        return True, {"name": name, "kernel": abi,
                      "reason": "old_kernel" if abi else "unneeded"}  # fmt: skip
    return False, None


def build_plan(
    autoremove: List[str],
    installed: List[str],
    keep: Set[str],
    policy: Optional[Policy] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """``(remove, kept)``: what goes, and each kernel package kept and why
    (a ``policy`` keeps more: ``never_remove``, ``orphans_off``)."""
    remove, kept = [], []
    candidates = list(autoremove) + [n for n in installed if is_kernel_package(n)]
    for name in dict.fromkeys(candidates):  # each once, in order
        goes, entry = _judge(name, autoremove, keep)
        if entry is not None:
            (remove if goes else kept).append(entry)
    remove, by_policy = policies.split_by_policy(remove, policy)
    return remove, kept + by_policy


_DEBIAN_BOOT = ("vmlinuz-{release}", "initrd.img-{release}")


def boot_path_problems(
    keep: Set[str],
    boot_dir: str = "/boot",
    files: Tuple[str, ...] = _DEBIAN_BOOT,
    modules_dir: str = "/usr/lib/modules",
) -> List[str]:
    """Protected kernels whose image or initramfs is missing after removal."""
    problems = []
    for release in kernel_state.installed_releases(boot_dir):
        if abi_of(release) not in keep:
            continue
        for name in (f.format(release=release) for f in files):
            places = [os.path.join(boot_dir, name)]
            if name.startswith("vmlinuz-"):
                # Fedora and Arch package the image here; /boot gets a copy
                # from the boot loader's tooling, or none (BLS, containers).
                places.append(os.path.join(modules_dir, release, "vmlinuz"))
            if not any(os.path.exists(p) for p in places):
                problems.append(name)
    if not any(abi_of(r) in keep for r in kernel_state.installed_releases(boot_dir)):
        problems.append(_("no protected kernel is installed"))
    return problems


def _uses_apt(system: str) -> bool:
    return system == "Linux" and bool(
        shutil.which("apt-get") and shutil.which("dpkg-query")
    )


def unavailable_reason(_lookup=None, system: Optional[str] = None) -> Optional[str]:
    """Capability probe: apt, or a package manager with a backend; a host
    with neither (Alpine keeps only a cache) is ``wrong_platform``."""
    import platform  # pylint: disable=import-outside-toplevel

    system = system or platform.system()
    if _uses_apt(system) or backends.detect(None, system) is not None:
        return None
    return "wrong_platform"


def _unsupported_text() -> Optional[str]:
    if unavailable_reason():
        return _("This host's package manager has no cleanup")
    return None


def split_unneeded(names: List[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """``(removable, kept)``: never a package the agent itself relies on."""
    removable, kept = [], []
    for name in names:
        if backends.agent_needs(name):
            kept.append({"name": name, "kernel": None, "reason": "agent_needs"})
        else:
            removable.append(name)
    return removable, kept


class PackageCleanup:
    """The agent's half of the package and kernel cleanup."""

    def __init__(self, agent_instance):
        self.agent = agent_instance
        self._tasks: set = set()

    async def _run(self, argv: List[str]) -> Tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, **_APT_ENV},
        )  # fmt: skip
        try:
            out, _err = await asyncio.wait_for(proc.communicate(), TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            return 124, _("timed out")
        return proc.returncode, (out or b"").decode("utf-8", "replace")

    async def _installed(self) -> Tuple[List[str], Dict[str, int]]:
        """The installed packages' names, and their sizes in bytes."""
        code, out = await self._run(["dpkg-query", "-W",
            "-f=${Package}\t${db:Status-Abbrev}\t${Installed-Size}\n"])  # fmt: skip
        if code != 0:
            raise RuntimeError(out.strip() or "dpkg-query")
        names = [line.split("\t")[0] for line in out.splitlines()
                 if "\t" in line and line.split("\t")[1].startswith("ii")]  # fmt: skip
        return names, policies.dpkg_sizes(out)

    async def plan(
        self, keep: Set[str], policy: Optional[Policy] = None
    ) -> Dict[str, Any]:
        code, out = await self._run(["apt-get", "-s", "autoremove", "--purge"])
        if code != 0:
            return {"status": "failed", "error": out.strip()[-2000:]}
        installed, sizes = await self._installed()
        remove, kept = build_plan(simulated_removals(out), installed, keep, policy)
        policies.add_sizes(remove, sizes)
        if remove:
            check = await self._simulate([p["name"] for p in remove])
            if check.get("error"):
                return {"status": "refused", "error": check["error"],
                        "packages": remove, "kept": kept}  # fmt: skip
        return {"status": "planned", "packages": remove, "kept": kept}

    async def _simulate(self, names: List[str]) -> Dict[str, Any]:
        """apt's own answer to removing exactly ``names``: refused when it
        would take anything else, or anything of a protected kernel."""
        code, out = await self._run(["apt-get", "-s", "remove", "--purge"] + names)
        if code != 0:
            return {"error": out.strip()[-2000:]}
        extra = [n for n in simulated_removals(out) if n not in set(names)]
        if extra:
            return {"error": _("apt would also remove: %s") % ", ".join(extra[:20])}
        return {}

    async def apply(
        self,
        keep: Set[str],
        approved: List[str],
        approve_plan: bool = False,
        policy: Optional[Policy] = None,
    ) -> Dict[str, Any]:
        """Remove ``approved`` -- or, after an automatic update run
        (``approve_plan``), this fresh plan -- and nothing else."""
        fresh = await self.plan(keep, policy)
        if fresh["status"] != "planned":
            return fresh
        planned = {p["name"]: p for p in fresh["packages"]}
        names = list(planned) if approve_plan else [n for n in approved if n in planned]
        if not names:
            return {"status": "done", "packages": [], "kept": fresh["kept"]}
        check = await self._simulate(names)
        if check.get("error"):
            return {"status": "refused", "error": check["error"],
                    "packages": [planned[n] for n in names], "kept": fresh["kept"]}  # fmt: skip
        code, out = await self._run(
            elevate(["apt-get", "remove", "--purge", "-y"] + names)
        )
        result = {"packages": [planned[n] for n in names], "kept": fresh["kept"]}
        if code != 0:
            return dict(result, status="failed", error=out.strip()[-2000:])
        problems = boot_path_problems(keep)
        if problems:
            return dict(result, status="boot_path_broken", error=", ".join(problems))
        return dict(result, status="done")

    def _backend(self) -> Optional[backends.Backend]:
        import platform  # pylint: disable=import-outside-toplevel

        system = platform.system()
        return None if _uses_apt(system) else backends.detect(self._run, system)

    async def _plan_with(
        self, backend, keep: Set[str], policy: Optional[Policy] = None
    ) -> Dict[str, Any]:
        """The same plan as apt's, in another package manager's words."""
        removable, kept = split_unneeded(await backend.unneeded())
        remove = [{"name": n, "kernel": None, "reason": "unneeded"} for n in removable]
        if backend.kernels_side_by_side:
            for ident in await backend.kernel_packages():
                abi = abi_of(ident)
                if not abi:
                    continue
                if abi in keep:
                    kept.append({"name": ident, "kernel": abi, "reason": "protected"})
                else:
                    remove.append(
                        {"name": ident, "kernel": abi, "reason": "old_kernel"}
                    )
        remove, by_policy = policies.split_by_policy(remove, policy)
        kept += by_policy
        if remove:
            policies.add_sizes(remove, await policies.package_sizes(
                backend.run, backend.name, [p["name"] for p in remove]))  # fmt: skip
            error = await self._simulate_with(backend, [p["name"] for p in remove])
            if error:
                return {"status": "refused", "error": error,
                        "packages": remove, "kept": kept}  # fmt: skip
        return {"status": "planned", "packages": remove, "kept": kept}

    @staticmethod
    async def _simulate_with(backend, names: List[str]) -> Optional[str]:
        """Refused when removing ``names`` would take anything else.  A
        simulation may print a package's name where the plan holds its full
        version (dnf, zypper): that name is one of ours."""
        removed, error = await backend.simulate(names)
        if removed is None:
            return error or _("The package manager's simulation failed")

        def ours(name: str) -> bool:
            return any(n == name or n.startswith(name + "-") for n in names)

        extra = [n for n in removed if not ours(n)]
        if extra:
            return _("the package manager would also remove: %s") % ", ".join(
                extra[:20]
            )
        return None

    async def _apply_with(self, backend, keep: Set[str], approved: List[str],
                          approve_plan: bool,
                          policy: Optional[Policy] = None) -> Dict[str, Any]:  # fmt: skip
        fresh = await self._plan_with(backend, keep, policy)
        if fresh["status"] != "planned":
            return fresh
        planned = {p["name"]: p for p in fresh["packages"]}
        names = list(planned) if approve_plan else [n for n in approved if n in planned]
        if not names:
            return {"status": "done", "packages": [], "kept": fresh["kept"]}
        error = await self._simulate_with(backend, names)
        result = {"packages": [planned[n] for n in names], "kept": fresh["kept"]}
        if error:
            return dict(result, status="refused", error=error)
        code, out = await backend.run(backend.remove_argv(names))
        if code != 0:
            return dict(result, status="failed", error=out.strip()[-2000:])
        if backend.kernels_side_by_side:
            problems = boot_path_problems(keep, files=backend.boot_files)
            if problems:
                return dict(
                    result, status="boot_path_broken", error=", ".join(problems)
                )
        return dict(result, status="done")

    async def _cleanup(self, backend, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """The plan or the apply, by this host's package manager."""
        keep = protected_abis(parameters.get("protected_releases") or [])
        policy = Policy.from_parameters(parameters)
        approved = [str(n) for n in parameters.get("approved") or []]
        approve_plan = bool(parameters.get("approve_plan"))
        try:
            if parameters.get("mode") != "apply":
                if backend is not None:
                    return await self._plan_with(backend, keep, policy)
                return await self.plan(keep, policy)
            if backend is not None:
                return await self._apply_with(backend, keep, approved,
                                              approve_plan, policy)  # fmt: skip
            return await self.apply(keep, approved, approve_plan, policy)
        except Exception as error:  # pylint: disable=broad-except
            logger.exception("package cleanup failed")
            return {"status": "failed", "error": str(error)[:2000]}

    async def execute(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        reason = _unsupported_text()
        backend, kind = None, None
        if reason:
            result: Dict[str, Any] = {"status": "unsupported", "error": reason}
        else:
            backend = self._backend()
            kind = backend.name if backend is not None else "apt"
            # Disabled snap revisions ride along (package_cleanup_snaps): the
            # package manager never sees their names.
            approved = [str(n) for n in parameters.get("approved") or []]
            result = await self._cleanup(backend, dict(
                parameters, approved=[n for n in approved if not snaps.is_snap(n)]))  # fmt: skip
            await snaps.step(self._run, parameters, Policy.from_parameters(parameters),
                             result, [n for n in approved if snaps.is_snap(n)])  # fmt: skip
        result["reclaimable_bytes"] = policies.reclaimable(result.get("packages") or [])
        result.update(await caches.cache_step(
            kind, backend.run if backend is not None else self._run, backend,
            "apply" if parameters.get("mode") == "apply" else "plan",
            bool(parameters.get("clean_caches")), result))  # fmt: skip
        return result

    async def _report(self, parameters: Dict[str, Any]) -> None:
        result = await self.execute(parameters)
        payload = dict(result, run_id=parameters.get("run_id"),
                       mode=parameters.get("mode") or "plan",
                       running_kernel=kernel_state.running_release())  # fmt: skip
        approval = self.agent.registration_manager.get_host_approval_from_db()
        if approval:
            payload["host_id"] = str(approval.host_id)
        message = self.agent.create_message("package_cleanup_result", payload)
        if not await self.agent.send_message(message):
            logger.warning("Could not queue the package cleanup result")

    async def package_cleanup(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Start a plan or an apply; the result follows as its own message."""
        if not parameters.get("run_id"):
            return {"success": False, "error": _("run_id is required")}
        await asyncio.sleep(0)  # the work runs in its own task, below
        task = asyncio.ensure_future(self._report(parameters))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return {"success": True, "started": True}
