#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Install development dependencies with platform-specific handling.

This script handles installation of dev dependencies with special cases for:
- NetBSD: grpcio requires C++17 flag due to GCC 10.5 limitations
- OpenBSD: Similar C++ standard issues
- Other platforms: Standard installation
"""

import os
import platform
import subprocess
import sys


def get_platform():
    """Detect the current platform."""
    system = platform.system().lower()
    return system


# Requirements are installed with --upgrade --upgrade-strategy eager: plain
# `pip install -r` leaves an installed package alone while it still meets its
# (usually unpinned) requirement, so a local venv kept vulnerable versions CI
# never sees.  `make security` (scripts/check_python_deps.py) checks the result.
def install_packages_with_env(packages, env_vars=None):
    """Install packages with optional environment variables."""
    if env_vars is None:
        env_vars = {}

    # Merge with current environment
    env = os.environ.copy()
    env.update(env_vars)

    cmd = [sys.executable, "-m", "pip", "install"] + packages

    print(f"Installing: {' '.join(packages)}")
    if env_vars:
        print(f"With environment: {env_vars}")

    result = subprocess.run(cmd, env=env, check=False)
    return result.returncode == 0


def install_grpcio_netbsd():
    """Install grpcio on NetBSD with C++17 flag and system libraries."""
    print("\n=== NetBSD detected: Installing grpcio with C++17 support ===")

    # grpcio requires:
    # - C++17 for std::optional support
    # - -fpermissive to work around abseil alloca() declaration conflicts
    # - System c-ares library (bundled version is incomplete)
    # - Proper include/library paths for /usr/pkg
    env_vars = {
        "CFLAGS": "-I/usr/pkg/include",
        "CXXFLAGS": "-std=c++17 -I/usr/pkg/include -fpermissive",
        "LDFLAGS": "-L/usr/pkg/lib -Wl,-R/usr/pkg/lib",
        "GRPC_PYTHON_BUILD_SYSTEM_OPENSSL": "1",
        "GRPC_PYTHON_BUILD_SYSTEM_ZLIB": "1",
        "GRPC_PYTHON_BUILD_SYSTEM_CARES": "1",
    }

    # First try without building (use wheel if available)
    print("Attempting to install grpcio from pre-built wheel...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "grpcio"],
        capture_output=True,
        check=False,
    )

    if result.returncode == 0:
        print("✓ grpcio installed from wheel")
        return True

    # If wheel fails, build from source with C++17
    print("Wheel not available, building from source with C++17...")
    success = install_packages_with_env(["grpcio", "--no-binary", "grpcio"], env_vars)

    if success:
        print("✓ grpcio built and installed with C++17")
    else:
        print("⚠ grpcio installation failed - semgrep may not work fully")
        print("  This is non-critical for development")

    return success


def _install_semgrep_bsd(system):
    """semgrep on NetBSD/OpenBSD, where grpcio may need building first."""
    # Install semgrep which pulls in grpcio
    print(f"\n=== Installing semgrep for {system} ===")

    if system == "netbsd":
        # Pre-install grpcio with C++17 flag before semgrep
        install_grpcio_netbsd()

    # Now install semgrep (will use already-installed grpcio or skip if failed)
    print("\nInstalling semgrep...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "semgrep"],
        capture_output=True,
        text=True,
        check=False,
    )

    if result.returncode == 0:
        print("✓ semgrep installed")
    else:
        # Check if semgrep is already installed
        check = subprocess.run(
            [sys.executable, "-c", "import semgrep"], capture_output=True, check=False
        )
        if check.returncode == 0:
            print("✓ semgrep already available")
        else:
            print("⚠ semgrep installation incomplete")
            print("  Security scanning in CI/CD will still work")


def main():
    """Main installation routine."""
    system = get_platform()

    print(f"Platform detected: {system}")
    print("=" * 60)

    # Standard dev dependencies live in requirements-dev.txt so the same
    # pins (notably black) apply locally and in CI.  Keep this script as
    # the entry point for platform-specific extras (grpcio/semgrep below).
    # Both files go through ONE resolver run: two eager-upgrade passes let
    # the second silently undo the first wherever the files disagree (black
    # 26.3.1 -> 26.10.0 every run), so `make security` saw a stale venv no
    # matter how often install-dev ran.  One pass reports the conflict.
    print("\n=== Installing requirements-dev.txt + requirements.txt ===")
    args = [
        "--upgrade",
        "--upgrade-strategy",
        "eager",
        "-r",
        "requirements-dev.txt",
        "-r",
        "requirements.txt",
    ]
    # OpenBSD packages linked into the venv (scripts/link-openbsd-package.sh)
    # stay at their packaged versions: an eager upgrade would otherwise try
    # to build them from source (cryptography cannot build on 8.0).
    constraints = os.path.join(sys.prefix, "openbsd-constraints.txt")
    if os.path.isfile(constraints):
        args += ["-c", constraints]
    if not install_packages_with_env(args):
        print("ERROR: Failed to install development dependencies")
        sys.exit(1)
    print("✓ Development dependencies installed")

    # Handle platform-specific packages
    if system in ["netbsd", "openbsd"]:
        _install_semgrep_bsd(system)
    else:
        # Linux, macOS, Windows - standard installation
        print("\n=== Installing semgrep ===")
        if install_packages_with_env(["semgrep"]):
            print("✓ semgrep installed")
        else:
            print("⚠ semgrep installation failed (non-critical)")

    print("\n" + "=" * 60)
    print("✓ Development dependencies installation complete!")

    return 0


if __name__ == "__main__":
    sys.exit(main())
