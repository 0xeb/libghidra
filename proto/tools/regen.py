#!/usr/bin/env python3
# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.
"""
Regenerate all protobuf stubs from proto source files.

Regenerates C++, Java, Rust, and Python stubs from the proto contracts in
libghidra/proto/libghidra/. Generated files go into language-specific
`generated/` directories; hand-written source code is never touched.

Usage:
    python regen.py --protoc /path/to/protoc --wkt-include /path/to/protobuf/src
    python regen.py --protoc /path/to/protoc --languages cpp java rust python
    python regen.py --protoc /path/to/protoc --languages rust

Requires:
    - protoc binary (pass via --protoc or set PROTOC env var)
    - WKT include path (pass via --wkt-include or set PROTOC_INCLUDE env var)
      This is the directory containing google/protobuf/any.proto etc.
    - For Rust: cargo (prost-build codegen crate)
    - For Python: protoc with built-in python_out (no extra plugin)

Output directories (relative to libghidra/):
    C++:    cpp/generated/libghidra/*.pb.{h,cc}
    Java:   ghidra-extension/src/main/generated/
    Rust:   rust/generated/libghidra.rs
    Python: python/src/libghidra/*_pb2.py
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Resolve libghidra root (two levels up from this script)
SCRIPT_DIR = Path(__file__).resolve().parent
PROTO_ROOT = SCRIPT_DIR.parent  # libghidra/proto
LIBGHIDRA_ROOT = PROTO_ROOT.parent  # libghidra/

PROTO_DIR = PROTO_ROOT / "libghidra"

# Output directories
CPP_OUT = LIBGHIDRA_ROOT / "cpp" / "generated"
JAVA_OUT = (
    LIBGHIDRA_ROOT
    / "ghidra-extension"
    / "src"
    / "main"
    / "generated"
)
RUST_CRATE_DIR = LIBGHIDRA_ROOT / "rust"
RUST_GENERATED = RUST_CRATE_DIR / "generated" / "libghidra.rs"
PYTHON_OUT = LIBGHIDRA_ROOT / "python" / "src"

ALL_LANGUAGES = ["cpp", "java", "rust", "python"]

# The protobuf release family the committed stubs (and the pinned protobuf-java
# 4.29.3 / generated C++ 5.29.3 gencode) require. protoc release 29.3 reports
# itself as `libprotoc 29.3` — the Java "4.29.3" and C++ "5.29.3" gencode both
# map to protoc release 29.x. Regenerating with any other train silently
# produces stubs the pinned runtimes cannot compile.
REQUIRED_PROTOC_MAJOR = 29


def find_protoc(args_protoc: str | None) -> Path:
    """Resolve protoc binary from --protoc arg, PROTOC env, or PATH."""
    if args_protoc:
        p = Path(args_protoc)
        if p.is_file():
            return p.resolve()
        raise FileNotFoundError(f"protoc not found at: {args_protoc}")

    env_protoc = os.environ.get("PROTOC")
    if env_protoc:
        p = Path(env_protoc)
        if p.is_file():
            return p.resolve()
        raise FileNotFoundError(f"PROTOC env points to missing file: {env_protoc}")

    which = shutil.which("protoc")
    if which:
        return Path(which)

    raise FileNotFoundError(
        "protoc not found. Pass --protoc, set PROTOC env var, or add protoc to PATH."
    )


def check_protoc_version(protoc: Path) -> None:
    """Require protoc to be from the compatible release family (major 29).

    Runs `protoc --version` and parses the release major. Modern protoc prints
    `libprotoc 29.3`; very old protoc prints three components with major 3
    (e.g. `libprotoc 3.21.12`). Anything but the required major exits non-zero.
    """
    try:
        out = subprocess.run(
            [str(protoc), "--version"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, OSError) as e:
        raise RuntimeError(f"failed to run '{protoc} --version': {e}") from e

    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", out)
    if not m:
        raise RuntimeError(f"could not parse protoc version from '{out}' ({protoc})")

    major = int(m.group(1))
    if major != REQUIRED_PROTOC_MAJOR:
        raise RuntimeError(
            f"incompatible protoc.\n"
            f"  found:    {out} ({protoc})\n"
            f"  required: protoc release {REQUIRED_PROTOC_MAJOR}.x "
            f"(matches the pinned protobuf-java 4.{REQUIRED_PROTOC_MAJOR}.3 and "
            f"the C++ 5.{REQUIRED_PROTOC_MAJOR}.3 gencode)\n"
            f"The committed stubs already match this train, so a normal build does\n"
            f"NOT need protoc. To regenerate, install protoc {REQUIRED_PROTOC_MAJOR}.3 from\n"
            f"  https://github.com/protocolbuffers/protobuf/releases "
            f"(tag v{REQUIRED_PROTOC_MAJOR}.3)."
        )
    print(f"protoc version: {out} (release {REQUIRED_PROTOC_MAJOR}.x, accepted)")


def find_wkt_include(args_wkt: str | None) -> Path | None:
    """Resolve WKT include directory from --wkt-include arg or PROTOC_INCLUDE env."""
    if args_wkt:
        p = Path(args_wkt)
        if (p / "google" / "protobuf" / "any.proto").is_file():
            return p.resolve()
        raise FileNotFoundError(
            f"WKT include path invalid (no google/protobuf/any.proto): {args_wkt}"
        )

    env_include = os.environ.get("PROTOC_INCLUDE")
    if env_include:
        p = Path(env_include)
        if (p / "google" / "protobuf" / "any.proto").is_file():
            return p.resolve()
        raise FileNotFoundError(
            f"PROTOC_INCLUDE env path invalid (no google/protobuf/any.proto): {env_include}"
        )

    return None


def collect_protos() -> list[Path]:
    """Collect all .proto files from the proto directory."""
    protos = sorted(PROTO_DIR.glob("*.proto"))
    if not protos:
        raise FileNotFoundError(f"No .proto files found in {PROTO_DIR}")
    return protos


def regen_cpp(protoc: Path, protos: list[Path], wkt: Path | None) -> None:
    """Regenerate C++ protobuf stubs."""
    print(f"\n[cpp] output: {CPP_OUT}")
    CPP_OUT.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(protoc),
        f"--proto_path={PROTO_ROOT}",
    ]
    if wkt:
        cmd.append(f"--proto_path={wkt}")
    cmd += [f"--cpp_out={CPP_OUT}", *[str(p) for p in protos]]
    print(f"[cpp] {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    print("[cpp] done")


def regen_java(protoc: Path, protos: list[Path], wkt: Path | None) -> None:
    """Regenerate Java protobuf stubs."""
    print(f"\n[java] output: {JAVA_OUT}")
    JAVA_OUT.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(protoc),
        f"--proto_path={PROTO_ROOT}",
    ]
    if wkt:
        cmd.append(f"--proto_path={wkt}")
    cmd += [f"--java_out={JAVA_OUT}", *[str(p) for p in protos]]
    print(f"[java] {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    print("[java] done")


def regen_rust(protoc: Path, wkt: Path | None) -> None:
    """Regenerate Rust protobuf stubs via the Rust crate build script."""
    print(f"\n[rust] crate: {RUST_CRATE_DIR}")

    if not RUST_CRATE_DIR.is_dir():
        raise FileNotFoundError(
            f"Rust crate not found at {RUST_CRATE_DIR}. "
            "Expected libghidra/rust/ with a Cargo.toml."
        )

    cargo = shutil.which("cargo")
    if not cargo:
        raise FileNotFoundError("cargo not found in PATH (required for Rust codegen)")

    env = os.environ.copy()
    env["PROTOC"] = str(protoc)
    if wkt:
        env["PROTOC_INCLUDE"] = str(wkt)

    # Build in a throwaway target dir. In a reused one, cargo may skip build.rs and
    # several out/ dirs (one per feature set) compete, so "the newest libghidra.rs"
    # can be a stale stub. A fresh dir always runs build.rs and holds exactly one.
    with tempfile.TemporaryDirectory(prefix="libghidra-regen-") as target_root:
        env["CARGO_TARGET_DIR"] = target_root
        cmd = [cargo, "build"]
        print(f"[rust] PROTOC={protoc} cargo build (in {RUST_CRATE_DIR}, target {target_root})")
        subprocess.run(cmd, cwd=str(RUST_CRATE_DIR), env=env, check=True)

        # Build-script output is <pkg>-<hash>/out before Cargo 1.100 and
        # <pkg>/<hash>/out from 1.100 on; match both layouts.
        target_build_dir = Path(target_root) / "debug" / "build"
        candidates = [
            *target_build_dir.glob("*/out/libghidra.rs"),
            *target_build_dir.glob("*/*/out/libghidra.rs"),
        ]
        if len(candidates) != 1:
            raise FileNotFoundError(
                f"expected exactly one generated libghidra.rs under {target_build_dir}, "
                f"found {len(candidates)}"
            )

        RUST_GENERATED.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(candidates[0], RUST_GENERATED)
        print(f"[rust] copied {candidates[0]} -> {RUST_GENERATED}")
    print("[rust] done")


def regen_python(protoc: Path, protos: list[Path], wkt: Path | None) -> None:
    """Regenerate Python protobuf stubs."""
    print(f"\n[python] output: {PYTHON_OUT / 'libghidra'}")
    PYTHON_OUT.mkdir(parents=True, exist_ok=True)

    # Create the Python package root inside src/libghidra.
    libghidra_pkg = PYTHON_OUT / "libghidra"
    libghidra_pkg.mkdir(exist_ok=True)
    (libghidra_pkg / "__init__.py").touch()

    cmd = [
        str(protoc),
        f"--proto_path={PROTO_ROOT}",
    ]
    if wkt:
        cmd.append(f"--proto_path={wkt}")
    cmd += [f"--python_out={PYTHON_OUT}", *[str(p) for p in protos]]
    print(f"[python] {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    print("[python] done")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Regenerate protobuf stubs for all languages."
    )
    parser.add_argument(
        "--protoc",
        help="Path to protoc binary (or set PROTOC env var)",
    )
    parser.add_argument(
        "--wkt-include",
        help="Path to protobuf WKT include dir containing google/protobuf/*.proto "
        "(or set PROTOC_INCLUDE env var)",
    )
    parser.add_argument(
        "--languages",
        nargs="+",
        choices=ALL_LANGUAGES,
        default=ALL_LANGUAGES,
        help=f"Languages to regenerate (default: all). Choices: {ALL_LANGUAGES}",
    )
    args = parser.parse_args()

    protoc = find_protoc(args.protoc)
    print(f"protoc: {protoc}")
    check_protoc_version(protoc)

    wkt = find_wkt_include(args.wkt_include)
    if wkt:
        print(f"WKT include: {wkt}")
    else:
        print("WKT include: (not specified, relying on protoc bundled includes)")

    protos = collect_protos()
    print(f"proto files: {len(protos)} in {PROTO_DIR}")
    for p in protos:
        print(f"  {p.name}")

    generators = {
        "cpp": lambda: regen_cpp(protoc, protos, wkt),
        "java": lambda: regen_java(protoc, protos, wkt),
        "rust": lambda: regen_rust(protoc, wkt),
        "python": lambda: regen_python(protoc, protos, wkt),
    }

    failed = []
    for lang in args.languages:
        try:
            generators[lang]()
        except Exception as e:
            print(f"\n[{lang}] FAILED: {e}", file=sys.stderr)
            failed.append(lang)

    print()
    if failed:
        print(f"FAILED: {', '.join(failed)}")
        sys.exit(1)
    else:
        print(f"All done: {', '.join(args.languages)}")


if __name__ == "__main__":
    main()
