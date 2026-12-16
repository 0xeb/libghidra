// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.
//
// Build script.
//
// Always:
//   - Regenerate Rust protobuf stubs via prost-build, falling back to the
//     pre-generated stubs in `generated/libghidra.rs` when protoc is
//     unavailable.
//
// When the `local` feature is enabled (CARGO_FEATURE_LOCAL is set):
//   - Compile the cxx FFI bridge in `cpp/bindings/rust_bridge.cpp`,
//     linking against the C++ libghidra engine.
//   - Look for headers and static libs via either:
//       LIBGHIDRA_PREBUILT_DIR  (single root with include/ and lib/)
//     or:
//       LIBGHIDRA_INCLUDE_DIR + LIBGHIDRA_LIB_DIR (set separately)
//   - Emit `cargo:rustc-link-lib=...` directives for the engine and its
//     transitive dependencies.
//   - When env vars aren't set, emit a `cargo:warning` and skip the C++
//     build. `cargo check` still succeeds; `cargo build` will fail at
//     link time with unresolved symbols.

use std::path::{Path, PathBuf};

fn main() {
    build_proto();
    build_local_bridge();
}

// ---------------------------------------------------------------------------
// Always-on: protobuf stubs for the live (HTTP) backend
// ---------------------------------------------------------------------------

fn build_proto() {
    if std::env::var_os("PROTOC").is_none() {
        if let Ok(path) = protoc_bin_vendored::protoc_bin_path() {
            std::env::set_var("PROTOC", path);
        }
    }
    if std::env::var_os("PROTOC_INCLUDE").is_none() {
        if let Ok(path) = protoc_bin_vendored::include_path() {
            std::env::set_var("PROTOC_INCLUDE", path);
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proto_root = manifest_dir
        .parent() // rust -> libghidra
        .unwrap()
        .join("proto");
    let proto_dir = proto_root.join("libghidra");
    let fallback = manifest_dir.join("generated").join("libghidra.rs");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed={}", proto_dir.display());
    println!("cargo:rerun-if-changed={}", fallback.display());

    // read_dir yields entries in unspecified filesystem order, and prost-build
    // emits messages in the order the files are handed to it -- so an unsorted
    // list makes generated/libghidra.rs layout depend on the filesystem. NTFS
    // happens to return names alphabetically, ext4 returns them in hash order
    // and reorders between checkouts, which made the committed stubs reproduce
    // locally but never on CI. Sort so the output is byte-identical everywhere.
    // proto/tools/regen.py already sorts for the other three languages.
    let mut protos: Vec<PathBuf> = std::fs::read_dir(&proto_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "proto"))
        .collect();
    protos.sort();

    if protos.is_empty() {
        copy_fallback(&fallback, &out_dir);
        return;
    }

    let includes: &[PathBuf] = &[proto_root];

    let mut config = prost_build::Config::new();
    let _ = config.out_dir(&out_dir);

    match config.compile_protos(&protos, includes) {
        Ok(()) => {}
        Err(e) => {
            println!(
                "cargo:warning=prost-build failed ({}), using pre-generated stubs",
                e
            );
            copy_fallback(&fallback, &out_dir);
        }
    }
}

fn copy_fallback(fallback: &Path, out_dir: &Path) {
    let dest = out_dir.join("libghidra.rs");
    std::fs::copy(fallback, &dest).expect("failed to copy pre-generated stubs to OUT_DIR");
}

// The same archives anywhere under `dir`: a CMake build tree keeps protobuf,
// utf8_range and abseil in its FetchContent `_deps/` subdirectories
// (LIBGHIDRA_DEPS_DIR), not beside libghidra's own archives.
fn bundled_protobuf_archives_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = bundled_protobuf_archives(dir);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                found.extend(bundled_protobuf_archives_under(&path));
            }
        }
    }
    found
}

fn bundled_protobuf_archives(lib_dir: &Path) -> Vec<PathBuf> {
    let mut archives = std::fs::read_dir(lib_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let stem = path.file_stem()?.to_str()?;
            let extension = path.extension()?.to_str()?;
            let is_archive =
                extension.eq_ignore_ascii_case("lib") || extension.eq_ignore_ascii_case("a");
            let is_dependency = stem == "libprotobuf"
                || stem.starts_with("absl_")
                || stem.starts_with("utf8_")
                || stem.starts_with("libabsl_")
                || stem.starts_with("libutf8_");
            (is_archive && is_dependency).then_some(path)
        })
        .collect::<Vec<_>>();
    archives.sort();
    archives.dedup();
    archives
}

// ---------------------------------------------------------------------------
// Conditional: cxx FFI bridge for the `local` (offline) backend
// ---------------------------------------------------------------------------

fn build_local_bridge() {
    if std::env::var_os("CARGO_FEATURE_LOCAL").is_none() {
        return;
    }

    println!("cargo:rerun-if-env-changed=LIBGHIDRA_PREBUILT_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_LINK_LIBS");
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_NO_LINK");

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cpp_root = manifest_dir.parent().unwrap().join("cpp");
    let bridge_cpp = cpp_root.join("bindings").join("rust_bridge.cpp");
    let bridge_hpp = cpp_root
        .join("bindings")
        .join("include")
        .join("libghidra")
        .join("rust_bridge.hpp");
    let bindings_inc = cpp_root.join("bindings").join("include");
    let public_inc = cpp_root.join("include");

    println!("cargo:rerun-if-changed={}", bridge_cpp.display());
    println!("cargo:rerun-if-changed={}", bridge_hpp.display());

    // Resolve include and library locations.
    let prebuilt = std::env::var("LIBGHIDRA_PREBUILT_DIR").ok();
    let extra_include = std::env::var("LIBGHIDRA_INCLUDE_DIR")
        .ok()
        .or_else(|| prebuilt.as_deref().map(|d| format!("{}/include", d)));
    let lib_dir = std::env::var("LIBGHIDRA_LIB_DIR")
        .ok()
        .or_else(|| prebuilt.as_deref().map(|d| format!("{}/lib", d)));

    let no_link = std::env::var_os("LIBGHIDRA_NO_LINK").is_some();

    let Some(extra_include) = extra_include else {
        println!(
            "cargo:warning=libghidra `local` feature is enabled but \
             neither LIBGHIDRA_PREBUILT_DIR nor LIBGHIDRA_INCLUDE_DIR is set; \
             skipping C++ bridge build. `cargo check` will pass but `cargo \
             build`/`cargo test` will fail at link time with unresolved symbols. \
             See rust/README.md for setup instructions."
        );
        return;
    };

    // Compile the cxx bridge into a static archive.
    let mut build = cxx_build::bridge("src/local_ffi.rs");
    let _ = build
        .file(&bridge_cpp)
        .include(&bindings_inc)
        .include(&public_inc)
        .include(&extra_include)
        .std("c++20")
        .flag_if_supported("/EHsc")
        .flag_if_supported("/std:c++20")
        .warnings(false);

    if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        build.compile("libghidra_rust_bridge");
    })) {
        println!(
            "cargo:warning=cxx_build failed for libghidra rust bridge: {:?}. \
             Make sure LIBGHIDRA_PREBUILT_DIR points at a libghidra SDK with \
             headers under include/ and static libs under lib/.",
            e
        );
        return;
    }

    if no_link {
        // User opted out of linker directives (e.g. they're staging a custom
        // link line). The cxx bridge compiled but the final binary will only
        // link if they emit their own -l directives.
        return;
    }

    // Library search path.
    if let Some(dir) = lib_dir.as_deref() {
        println!("cargo:rustc-link-search=native={}", dir);
        // Relink when a prebuilt libghidra archive changes. Without this, a
        // rebuilt C++ library leaves every Rust test binary linked against the
        // old one: nothing Rust-side changed, so cargo reuses it.
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let archive = matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("lib") | Some("a")
                );
                if archive && name.contains("libghidra") {
                    println!("cargo:rerun-if-changed={}", path.display());
                }
            }
        }
    } else {
        println!(
            "cargo:warning=LIBGHIDRA_LIB_DIR / LIBGHIDRA_PREBUILT_DIR not set; \
             cxx bridge compiled but no library search path emitted. Set \
             LIBGHIDRA_LIB_DIR before linking."
        );
    }

    // On Debian/Ubuntu the system protobuf archive lives under
    // /usr/lib/<multiarch-triple>/, which rustc does not search by default.
    // Resolve the triple via `gcc -print-multiarch` so this works on every
    // multi-arch system without a hardcoded list.
    let target_os_for_multiarch = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os_for_multiarch == "linux" {
        if let Ok(out) = std::process::Command::new("gcc")
            .arg("-print-multiarch")
            .output()
        {
            if out.status.success() {
                if let Ok(triple) = std::str::from_utf8(&out.stdout) {
                    let triple = triple.trim();
                    if !triple.is_empty() {
                        println!("cargo:rustc-link-search=native=/usr/lib/{}", triple);
                    }
                }
            }
        }
    }
    // Allow users to inject extra search paths (e.g. for Homebrew protobuf
    // on macOS) without hand-editing build.rs. Colon-separated.
    if let Ok(extra) = std::env::var("LIBGHIDRA_EXTRA_LIB_PATHS") {
        let separator = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            ';'
        } else {
            ':'
        };
        for p in extra.split(separator).filter(|s| !s.is_empty()) {
            println!("cargo:rustc-link-search=native={}", p);
        }
    }
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_EXTRA_LIB_PATHS");

    // Library list. Default mirrors what the Python wheel CI links against.
    //
    // We have to walk a fine line here. rustc's `-l static=foo` directive
    // SHOULD locate `libfoo.a` in the search paths and pass it to the
    // linker — but in practice, with our setup, rustc silently dropped
    // every `static=` directive except the one with `+whole-archive` on
    // it (observed on aarch64 with rustc 1.95). Symptoms: the cc
    // invocation contained `liblibghidra_local.a` but neither
    // `liblibghidra_client.a` nor `libbfd.a` despite both being declared.
    // To sidestep that quirk, we pass static libs as raw linker arguments
    // (`-Wl,-Bstatic`, `-Wl,/abs/path/to/lib.a`) which the linker can't
    // ignore. Dynamic libs still go through rustc-link-lib so the search-
    // path resolution + --as-needed handling works as expected.
    //
    // `+whole-archive` is required for libghidra_local: Ghidra's
    // ArchitectureCapability and loader code register themselves via
    // static initializers, and libbfd-using objects (loadimage_bfd,
    // bfd_arch, etc.) are otherwise dropped because the cxx bridge
    // doesn't directly reference their symbols.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let mut bundled_dependencies = lib_dir
        .as_deref()
        .map(Path::new)
        .map(bundled_protobuf_archives)
        .unwrap_or_default();
    // A development build tree: libghidra's archives in LIBGHIDRA_LIB_DIR, the
    // protobuf/abseil ones it was built against under LIBGHIDRA_DEPS_DIR. Linking
    // those (not a system libprotobuf of another version) keeps the ABI the
    // generated stubs were compiled for.
    if let Ok(deps) = std::env::var("LIBGHIDRA_DEPS_DIR") {
        if !deps.is_empty() {
            bundled_dependencies.extend(bundled_protobuf_archives_under(Path::new(&deps)));
            bundled_dependencies.sort();
            bundled_dependencies.dedup();
        }
    }
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_DEPS_DIR");
    let has_bundled_protobuf = bundled_dependencies
        .iter()
        .any(|path| path.file_stem().and_then(|stem| stem.to_str()) == Some("libprotobuf"));

    if let Some(lib_dir_str) = lib_dir.as_deref() {
        if target_os == "windows" {
            let lib_dir_path = std::path::Path::new(lib_dir_str);
            if lib_dir_path.join("libghidra_local.lib").exists() {
                println!("cargo:rustc-link-lib=static:+whole-archive=libghidra_local");
            }
            if lib_dir_path.join("libghidra_client.lib").exists() {
                println!("cargo:rustc-link-lib=static=libghidra_client");
            }

            // The Windows release bundle is self-contained. libghidra_client
            // is built against protobuf's bundled Abseil, so linking only the
            // two libghidra archives leaves hundreds of unresolved protobuf
            // and absl symbols. Discover the flattened dependency archives
            // staged beside them by CI (or under LIBGHIDRA_DEPS_DIR in a dev
            // tree). Sorting keeps the emitted link line deterministic;
            // link.exe resolves archive order transitively.
            let mut seen_dirs = std::collections::HashSet::new();
            for dependency in &bundled_dependencies {
                if let Some(parent) = dependency.parent() {
                    if !parent.as_os_str().is_empty() && seen_dirs.insert(parent.to_path_buf()) {
                        println!("cargo:rustc-link-search=native={}", parent.display());
                    }
                }
                if let Some(stem) = dependency.file_stem().and_then(|stem| stem.to_str()) {
                    println!("cargo:rustc-link-lib=static={stem}");
                }
            }

            // Ghidra's bundled zlib objects use MSVC whole-program
            // optimization. Enable LTCG in every Rust final link that consumes
            // libghidra_local so link.exe does not restart with LNK4075.
            println!("cargo:rustc-link-arg=/LTCG");
        } else if target_os == "macos" {
            let abs = |stem: &str| format!("{}/lib{}.a", lib_dir_str, stem);

            // ld64 has no GNU --whole-archive/--start-group flags. Force-load
            // each SDK archive instead: this preserves Ghidra's registration
            // initializers and makes the bundled Protobuf/Abseil dependency
            // graph independent of archive order.
            for stem in &["libghidra_local", "libghidra_client"] {
                let path = abs(stem);
                if std::path::Path::new(&path).exists() {
                    println!("cargo:rustc-link-arg=-Wl,-force_load,{path}");
                }
            }
            for dependency in &bundled_dependencies {
                println!(
                    "cargo:rustc-link-arg=-Wl,-force_load,{}",
                    dependency.display()
                );
            }
        } else {
            // GNU ld. Every library goes through rustc-link-lib, which cargo hands on
            // to the crates that depend on this one: rustc-link-arg reaches only this
            // package's own targets, so a downstream crate using the `local` feature
            // linked without libghidra at all. `-bundle` keeps each archive out of
            // this crate's rlib and passes it to the final link as it is (bundling is
            // what made plain `static=` archives seem to vanish from the cc command);
            // `+whole-archive` keeps Ghidra's static registration initializers
            // (libghidra_local) and makes the bundled abseil graph, which has cycles,
            // independent of archive order. Dynamic libraries come after the
            // archives, so --as-needed keeps the ones they use.
            let lib_dir_path = Path::new(lib_dir_str);
            println!("cargo:rustc-link-search=native={}", lib_dir_str);
            if lib_dir_path.join("liblibghidra_local.a").exists() {
                println!("cargo:rustc-link-lib=static:+whole-archive,-bundle=libghidra_local");
            }
            if lib_dir_path.join("liblibghidra_client.a").exists() {
                println!("cargo:rustc-link-lib=static:-bundle=libghidra_client");
            }
            // A bundled libbfd and the archives it needs (the CI SDK stages them).
            for stem in &["bfd", "iberty", "sframe", "zstd"] {
                if lib_dir_path.join(format!("lib{stem}.a")).exists() {
                    println!("cargo:rustc-link-lib=static:-bundle={stem}");
                }
            }
            // protobuf and abseil whole (abseil's archives reference each other in
            // cycles); utf8_range and utf8_validity, which define the same symbols
            // and only protobuf uses, as plain archives after them.
            for whole in [true, false] {
                for dependency in &bundled_dependencies {
                    let dir = dependency.parent();
                    let file = dependency.file_name().and_then(|name| name.to_str());
                    let (Some(dir), Some(file)) = (dir, file) else {
                        continue;
                    };
                    if file.starts_with("libutf8_") == whole {
                        continue;
                    }
                    let modifiers = if whole {
                        "+whole-archive,-bundle,+verbatim"
                    } else {
                        "-bundle,+verbatim"
                    };
                    println!("cargo:rustc-link-search=native={}", dir.display());
                    println!("cargo:rustc-link-lib=static:{modifiers}={file}");
                }
            }

            // After the archives:
            //   sqrt           (libghidra_local::float.cc)         -> libm
            //   __stack_chk_*  (libbfd built with -fstack-protector)-> libc
            //   __aarch64_*    (libgcc atomic builtins)             -> libgcc_s
            //   compress*      (libbfd compressed-section handling) -> libz
            //   ZSTD_*         (libbfd >= 2.38 section decompression) -> libzstd
            for lib in &["m", "c", "gcc_s", "z", "zstd"] {
                println!("cargo:rustc-link-lib=dylib={}", lib);
            }

            // glibc >= 2.36 (Debian bookworm+, Ubuntu 24.04+, Fedora 36+) moved
            // __stack_chk_guard from libc.so.6 to ld-linux.so (the ELF
            // interpreter). When a source-built libiberty.a / libbfd.a was
            // compiled with -fstack-protector-strong, the linker errors with
            // "DSO missing from command line" unless ld-linux.so is on the
            // command line explicitly. Harmless on older glibc (manylinux 2.28)
            // where the symbol is still in libc. readelf + /proc/self/exe are
            // Linux-only.
            if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
                if let Some(interp) = elf_interpreter() {
                    let interp = Path::new(&interp);
                    if let (Some(dir), Some(file)) = (
                        interp.parent(),
                        interp.file_name().and_then(|name| name.to_str()),
                    ) {
                        println!("cargo:rustc-link-search=native={}", dir.display());
                        println!("cargo:rustc-link-lib=dylib:+verbatim={file}");
                    }
                }
            }
        }
    } else {
        // No prebuilt-dir: fall back to rustc-link-lib so a hand-built SDK
        // with -L set externally still resolves through rustc's normal path.
        println!("cargo:rustc-link-lib=static:+whole-archive=libghidra_local");
        println!("cargo:rustc-link-lib=static=libghidra_client");
    }

    if let Ok(link_libs) = std::env::var("LIBGHIDRA_LINK_LIBS") {
        for item in link_libs
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if target_os == "windows" && item.to_ascii_lowercase().ends_with(".lib") {
                let path = std::path::Path::new(item);
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        println!("cargo:rustc-link-search=native={}", parent.display());
                    }
                }
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    println!("cargo:rustc-link-lib=static={}", stem);
                }
            } else if target_os == "windows" {
                println!("cargo:rustc-link-lib=dylib={}", item);
            } else {
                println!("cargo:rustc-link-lib={}", item);
            }
        }
    }

    // Dynamic deps still go through rustc-link-lib (search-path-aware).
    // Order matters with --as-needed: libs that satisfy unresolved symbols
    // from the static archives above must come first. libm is listed early
    // because libghidra_local.a's float.cc references sqrt; libstdc++
    // pulls libm.so.6 implicitly but ld errors out with "DSO missing from
    // command line" unless we also list it explicitly.
    let default_dylibs = if target_os == "windows" {
        ""
    } else if has_bundled_protobuf {
        "m,z"
    } else {
        "m,protobuf,z"
    };
    let dylibs =
        std::env::var("LIBGHIDRA_LINK_DYLIBS").unwrap_or_else(|_| default_dylibs.to_string());
    for lib in dylibs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        println!("cargo:rustc-link-lib=dylib={}", lib);
    }
    println!("cargo:rerun-if-env-changed=LIBGHIDRA_LINK_DYLIBS");

    // Platform-specific runtime deps (libbfd / libiberty are handled above
    // via the explicit -Wl,/abs/path/to/lib.a route when the prebuilt
    // archive bundles them; otherwise we fall back to system libbfd here).
    let bundled_bfd = lib_dir
        .as_deref()
        .map(|d| std::path::Path::new(&format!("{}/libbfd.a", d)).exists())
        .unwrap_or(false);
    match target_os.as_str() {
        "linux" => {
            if !bundled_bfd {
                // No bundled libbfd.a in the SDK — link the system libbfd.so.
                // Note: this exposes the user to bfd ABI shifts between
                // binutils versions; bundling is preferred (CI does this on
                // the linux-* matrix).
                println!("cargo:rustc-link-lib=dylib=bfd");
            }
            println!("cargo:rustc-link-lib=dylib=dl");
            println!("cargo:rustc-link-lib=dylib=pthread");
            println!("cargo:rustc-link-lib=dylib=stdc++");
        }
        "macos" => {
            println!("cargo:rustc-link-lib=dylib=c++");
        }
        "windows" => {
            println!("cargo:rustc-link-lib=dylib=ws2_32");
            println!("cargo:rustc-link-lib=dylib=crypt32");
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Helper: read the ELF interpreter (ld-linux.so) of the build host process.
//
// On glibc ≥ 2.36 (Debian bookworm+, Ubuntu 24.04+, Fedora 36+),
// `__stack_chk_guard` moved out of libc.so.6 into ld-linux.so. A
// source-built libiberty.a or libbfd.a compiled with
// -fstack-protector-strong references that symbol, and GNU ld errors with
// "DSO missing from command line" unless ld-linux.so is on the command
// line explicitly. We resolve the path by parsing `readelf -l` of the
// running build process — same interpreter the resulting binary will
// use when build host == target host.
// ---------------------------------------------------------------------------
fn elf_interpreter() -> Option<String> {
    let out = std::process::Command::new("readelf")
        .args(["-l", "/proc/self/exe"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.split("Requesting program interpreter:").nth(1) {
            let path = rest.trim().trim_end_matches(']').trim().to_string();
            if !path.is_empty() && std::path::Path::new(&path).exists() {
                return Some(path);
            }
        }
    }
    None
}
