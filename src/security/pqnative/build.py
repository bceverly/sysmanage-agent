#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Compile _pqnative.c for the Python running this script.

The BSD packages run it at build time with the Python the package depends on
(the OpenBSD port's ${MODPY_BIN}, the FreeBSD/NetBSD port's interpreter).
The directory is shared, byte-identical, by sysmanage-agent
(src/security/pqnative) and sysmanage (backend/security/pqnative):

    python3 -I <this directory>/build.py [--cc cc] [--check] [--plain-name]

It writes ``_pqnative<EXT_SUFFIX>`` beside this file, where pq_native.py
looks.  Plain C, no assembly and no setuptools: one compiler call, so it
builds the same way on every OS and architecture.  ``--check`` then loads
the result and runs one ML-KEM round trip and one ML-DSA signature, so a
package never ships a module that does not work.

Exit status: 0 built (and checked), 1 the compiler failed, 2 the check failed.
"""

import argparse
import importlib.util
import os
import pathlib
import shlex
import subprocess  # nosec B404  # runs the C compiler with fixed arguments
import sys
import sysconfig

HERE = pathlib.Path(__file__).resolve().parent


def command(compiler: str, output: pathlib.Path) -> list:
    """The compiler invocation for this interpreter and OS."""
    include = sysconfig.get_paths()["include"]
    args = shlex.split(compiler) + [
        "-O2",
        "-fPIC",
        "-fvisibility=hidden",
        f"-I{HERE / 'vendor' / 'mlkem'}",
        f"-I{HERE / 'vendor' / 'mldsa'}",
        f"-I{include}",
    ]
    if sys.platform == "darwin":
        # Python symbols resolve from the loading interpreter.
        args += ["-bundle", "-undefined", "dynamic_lookup"]
    else:
        args += ["-shared"]
    return args + [str(HERE / "_pqnative.c"), "-o", str(output)]


def check(output: pathlib.Path) -> bool:
    """Load the module just built and run each algorithm once."""
    spec = importlib.util.spec_from_file_location("_pqnative", output)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    public, secret = module.mlkem768_keypair(os.urandom(64))
    shared, ciphertext = module.mlkem768_encaps(public, os.urandom(32))
    if module.mlkem768_decaps(secret, ciphertext) != shared:
        return False
    public, secret = module.mldsa87_keypair(os.urandom(32))
    signature = module.mldsa87_sign(secret, b"check", os.urandom(32))
    return module.mldsa87_verify(public, b"check", signature) and not (
        module.mldsa87_verify(public, b"other", signature)
    )


def main(argv=None) -> int:
    """Build, optionally check; see the module docstring for exit codes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--cc",
        default=os.environ.get("CC") or "cc",
        help="C compiler (default $CC or cc)",
    )
    parser.add_argument(
        "--check", action="store_true", help="load and self-test the result"
    )
    parser.add_argument(
        "--plain-name",
        action="store_true",
        help="write _pqnative.so (a package list needs a fixed name; Python "
        "loads the plain suffix too)",
    )
    options = parser.parse_args(argv)

    suffix = ".so" if options.plain_name else sysconfig.get_config_var("EXT_SUFFIX")
    output = HERE / f"_pqnative{suffix}"
    try:
        status = subprocess.run(  # nosec B603  # fixed compiler arguments
            command(options.cc, output), check=False
        ).returncode
    except OSError as error:  # the compiler is not there at all
        status = f"{error.strerror}"
    if status != 0:
        print(
            f"build.py: the C compiler failed ({options.cc}: {status}).  "
            "Install a C compiler and this Python's headers, then run it again.",
            file=sys.stderr,
        )
        return 1
    if options.check and not check(output):
        print(
            f"build.py: {output.name} built but failed its self-test", file=sys.stderr
        )
        output.unlink()
        return 2
    print(f"build.py: built {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
