# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""installer/cross/plt_weak.py: NetBSD riscv64's weak PLT slots (2026-12-16).

Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
NetBSD 11's riscv run-time linker fails a whole RTLD_NOW dlopen(), with no
message, when a PLT slot names a weak symbol that nothing defines: gRPC's
cygrpc module would not import on NetBSD 11 riscv64.  plt_weak.py points
those slots at symbol 0; a weak symbol something defines keeps its slot.
The objects here are real ones, linked by clang and lld for RISC-V (and
x86-64, which must be left alone); without them the tests are skipped.
"""

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CROSS = ROOT / "installer" / "cross"
TOOL = CROSS / "plt_weak.py"

_SPEC = importlib.util.spec_from_file_location("plt_weak", TOOL)
plt_weak = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(plt_weak)

CALLER = """
__attribute__((weak)) void nowhere(void);
__attribute__((weak)) void somewhere(void);
void strong(void);
void call(void) {
    if (nowhere) nowhere();
    if (somewhere) somewhere();
    strong();
}
"""
DEFINER = "void somewhere(void) {}\nvoid strong(void) {}\n"


def _link(tmp_path, name, source, target):
    if not (shutil.which("clang") and shutil.which("ld.lld")):
        pytest.skip("needs clang and ld.lld")
    src = tmp_path / f"{name}.c"
    src.write_text(source, encoding="utf-8")
    out = tmp_path / f"{name}.so"
    cmd = [
        "clang",
        f"--target={target}",
        "-fPIC",
        "-shared",
        "-nostdlib",
        "-fuse-ld=lld",
        "-Wl,--allow-shlib-undefined",
        "-o",
        str(out),
        str(src),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        pytest.skip(f"clang cannot link for {target}: {result.stderr.strip()[:200]}")
    return out


def _slots(path):
    """{symbol name: symbol index} of the object's JUMP_SLOT relocations."""
    elf = plt_weak.Elf.read(str(path))
    names = elf.symbols()
    return {
        (names[info >> 32][0] if info >> 32 else ""): info >> 32
        for _off, info in elf.plt_relocations()
    }


def _objects(tmp_path, target):
    lib = tmp_path / "lib"
    lib.mkdir()
    definer = _link(tmp_path, "definer", DEFINER, target)
    shutil.move(definer, lib / "libdefiner.so")
    caller = _link(tmp_path, "caller", CALLER, target)
    return lib, caller


def test_only_the_slot_nothing_defines_is_unbound(tmp_path):
    lib, caller = _objects(tmp_path, "riscv64-unknown-linux-gnu")
    before = _slots(caller)
    assert {"nowhere", "somewhere", "strong"} <= set(before)
    assert plt_weak.main(["--check", "--lib", str(lib), str(tmp_path)]) == 1
    assert plt_weak.main(["--lib", str(lib), str(tmp_path)]) == 0
    after = _slots(caller)
    assert "nowhere" not in after and after[""] == 0
    assert after["somewhere"] == before["somewhere"]
    assert after["strong"] == before["strong"]
    # Once done, the check passes and a second run changes nothing.
    data = caller.read_bytes()
    assert plt_weak.main(["--check", "--lib", str(lib), str(tmp_path)]) == 0
    assert plt_weak.main(["--lib", str(lib), str(tmp_path)]) == 0
    assert caller.read_bytes() == data


def test_a_definition_anywhere_in_the_tree_counts(tmp_path):
    lib, caller = _objects(tmp_path, "riscv64-unknown-linux-gnu")
    other = tmp_path / "tree" / "sub"
    other.mkdir(parents=True)
    _link(other, "nowhere", "void nowhere(void) {}\n", "riscv64-unknown-linux-gnu")
    data = caller.read_bytes()
    assert plt_weak.main(["--check", "--lib", str(lib), str(tmp_path)]) == 0
    assert plt_weak.main(["--lib", str(lib), str(tmp_path)]) == 0
    assert caller.read_bytes() == data


def test_other_processors_are_left_alone(tmp_path):
    lib, caller = _objects(tmp_path, "x86_64-unknown-linux-gnu")
    data = caller.read_bytes()
    assert plt_weak.main(["--lib", str(lib), str(tmp_path)]) == 0
    assert caller.read_bytes() == data


def test_no_definitions_read_is_an_error(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert plt_weak.main(["--lib", str(empty), str(empty)]) == 1


def test_assemble_unbinds_and_checks_on_netbsd_riscv64_only():
    text = (CROSS / "assemble.sh").read_text(encoding="utf-8")
    guard = '[ "$CROSS_OS" = netbsd ] && [ "$CROSS_ARCH" = riscv64 ]'
    runs = re.findall(
        r'plt_weak\.py"( --check)? *\\?\s*--lib "\$SYSROOT/lib" --lib "\$SYSROOT/usr/lib" "\$root"',
        text,
    )
    assert sorted(runs) == ["", " --check"], runs
    assert text.count(guard) == 2
    # One run over the whole tree: a definition anywhere in it counts.
    assert "plt_weak.py" not in "".join(
        line for line in text.splitlines() if "xargs" in line
    )
