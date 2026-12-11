# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Prove the vendored post-quantum C module on this machine's architecture.

    python3 -I scripts/pqnative_arch_check.py --cc gcc PQNATIVE_DIR

Run by .github/workflows/pq-native-arch.yml on aarch64 and riscv64 (and by
tests on x86_64), with no third-party packages, so it also runs where
``cryptography`` has no wheel (riscv64).  It:

1. compiles the module with ``-std=c99 -Wall -Wextra -Werror`` (warnings fail);
2. builds it with the repository's own build.py and loads it;
3. computes a known-answer digest over fixed-seed ML-KEM-768 / ML-DSA-87
   outputs, which must equal EXPECTED: byte-identical to x86_64, where
   tests/test_pq_native.py proves the module interoperates with OpenSSL;
4. refuses tampered ciphertexts, signatures and messages;
5. where ``cryptography`` has ML-KEM / ML-DSA, checks both directions
   against it (each side accepts the other's ciphertexts and signatures).

The module file and this script are identical in sysmanage and
sysmanage-agent.  Exit 0 = proven, 1 = failed.
"""

import argparse
import hashlib
import importlib.util
import pathlib
import shlex
import shutil
import subprocess  # nosec B404  # runs the compiler and build.py only
import sys
import sysconfig
import tempfile

ROUNDS = 50

# sha256 over ROUNDS fixed-seed rounds (see known_answers), measured on
# x86_64, aarch64 and riscv64 (2026-12-11).  Changes only if the vendored C
# or the derivation below changes -- then re-measure on x86_64, where
# test_pq_native.py cross-checks the module against OpenSSL.
EXPECTED = "a75f1ebe64ffbf1e48f265aa09e4250ccb87dbe8547163abb97d94ba7e6194ef"


def _seed(label: str, index: int, size: int) -> bytes:
    """Deterministic bytes for one round (SHAKE-256 of a label)."""
    return hashlib.shake_256(f"{label}:{index}".encode()).digest(size)


def _load(path: pathlib.Path):
    spec = importlib.util.spec_from_file_location("_pqnative", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def warnings_as_errors(compiler: str, source_dir: pathlib.Path) -> None:
    """Compile the module with every warning fatal (object file only)."""
    include = sysconfig.get_paths()["include"]
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(  # nosec B603  # fixed arguments
            shlex.split(compiler)
            + ["-std=c99", "-Wall", "-Wextra", "-Werror", "-O2", "-fPIC", "-c",
               f"-I{source_dir / 'vendor' / 'mlkem'}",
               f"-I{source_dir / 'vendor' / 'mldsa'}", f"-I{include}",
               str(source_dir / "_pqnative.c"), "-o", str(pathlib.Path(tmp) / "m.o")],
            check=True,
        )  # fmt: skip


def build(compiler: str, source_dir: pathlib.Path, work: pathlib.Path) -> pathlib.Path:
    """The module, built and self-checked by the repository's own build.py,
    in a copy of the directory (build.py writes beside itself)."""
    copy = work / "pqnative"
    shutil.copytree(
        source_dir, copy, ignore=shutil.ignore_patterns("*.so", "*.pyd", "__pycache__")
    )
    subprocess.run(  # nosec B603  # fixed arguments
        [sys.executable, "-I", str(copy / "build.py"), "--cc", compiler, "--check", "--plain-name"],
        check=True,
    )  # fmt: skip
    return copy / "_pqnative.so"


def known_answers(module) -> str:
    """The digest of every output of ROUNDS fixed-seed rounds."""
    digest = hashlib.sha256()
    for i in range(ROUNDS):
        kem_public, kem_secret = module.mlkem768_keypair(_seed("kem-keypair", i, 64))
        shared, ciphertext = module.mlkem768_encaps(
            kem_public, _seed("kem-encaps", i, 32)
        )
        dsa_public, dsa_secret = module.mldsa87_keypair(_seed("dsa-keypair", i, 32))
        message = _seed("message", i, 1 + i * 7)
        signature = module.mldsa87_sign(dsa_secret, message, _seed("dsa-sign", i, 32))
        for part in (kem_public, kem_secret, shared, ciphertext,
                     dsa_public, dsa_secret, signature):  # fmt: skip
            digest.update(len(part).to_bytes(4, "big") + part)
    return digest.hexdigest()


def _flip(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


def tampering_refused(module) -> bool:
    """Altered ciphertexts give another secret; altered signatures fail."""
    for i in range(ROUNDS):
        public, secret = module.mlkem768_keypair(_seed("t-kem", i, 64))
        shared, ciphertext = module.mlkem768_encaps(public, _seed("t-enc", i, 32))
        if module.mlkem768_decaps(secret, ciphertext) != shared:
            return False
        if (
            module.mlkem768_decaps(secret, _flip(ciphertext, i % len(ciphertext)))
            == shared
        ):
            return False
        public, secret = module.mldsa87_keypair(_seed("t-dsa", i, 32))
        signature = module.mldsa87_sign(secret, b"m%d" % i, _seed("t-sig", i, 32))
        if not module.mldsa87_verify(public, b"m%d" % i, signature):
            return False
        if module.mldsa87_verify(
            public, b"m%d" % i, _flip(signature, i % len(signature))
        ):
            return False
        if module.mldsa87_verify(public, b"x%d" % i, signature):
            return False
    return True


def against_cryptography(module) -> str:
    """Both directions against cryptography's OpenSSL, or why not run."""
    # pylint: disable=import-outside-toplevel
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        mlkem.MLKEM768PrivateKey.generate()
        mldsa.MLDSA87PrivateKey.generate()
    except Exception as error:  # pylint: disable=broad-exception-caught
        return (
            f"skipped ({type(error).__name__}: no ML-KEM / ML-DSA in cryptography here)"
        )

    def raw(key) -> bytes:
        return key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    for i in range(ROUNDS):
        # OpenSSL encapsulates to our key; we encapsulate to OpenSSL's.
        public, secret = module.mlkem768_keypair(_seed("x-kem", i, 64))
        shared, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(
            public
        ).encapsulate()
        if module.mlkem768_decaps(secret, ciphertext) != shared:
            raise AssertionError("our decapsulation of OpenSSL's ciphertext differs")
        other = mlkem.MLKEM768PrivateKey.generate()
        shared, ciphertext = module.mlkem768_encaps(
            raw(other.public_key()), _seed("x-enc", i, 32)
        )
        if other.decapsulate(ciphertext) != shared:
            raise AssertionError("OpenSSL's decapsulation of our ciphertext differs")
        # Each side verifies the other's signatures.
        public, secret = module.mldsa87_keypair(_seed("x-dsa", i, 32))
        message = b"x%d" % i
        signature = module.mldsa87_sign(secret, message, _seed("x-sig", i, 32))
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(signature, message)
        key = mldsa.MLDSA87PrivateKey.generate()
        if not module.mldsa87_verify(raw(key.public_key()), message, key.sign(message)):
            raise AssertionError("our verification refused OpenSSL's signature")
    return f"{ROUNDS} rounds both ways"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cc", default="cc", help="the C compiler (gcc, clang ...)")
    parser.add_argument("pqnative", type=pathlib.Path, help="the pqnative directory")
    args = parser.parse_args(argv)
    source_dir = args.pqnative.resolve()
    warnings_as_errors(args.cc, source_dir)
    print(f"[OK] {args.cc}: -std=c99 -Wall -Wextra -Werror")
    with tempfile.TemporaryDirectory() as tmp:
        module = _load(build(args.cc, source_dir, pathlib.Path(tmp)))
        digest = known_answers(module)
        print(f"known-answer digest: {digest}")
        if digest != EXPECTED:
            print(f"[FAIL] expected {EXPECTED} (x86_64)")
            return 1
        if not tampering_refused(module):
            print("[FAIL] a tampered ciphertext, signature or message was accepted")
            return 1
        print(f"[OK] {ROUNDS} rounds of tampering refused")
        print(f"[OK] against cryptography: {against_cryptography(module)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
