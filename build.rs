//! Build script. On a Windows target each program gets a version resource (product
//! name, version, description; spec 15, chunk C7), compiled by Zig's own resource
//! compiler (`zig rc`) and handed to the linker as a `.res` file. The Windows build
//! route is the Zig toolchain (decision Q7), which has no `windres`, so the
//! `winresource` crate cannot be used; `zig rc` adds no crate. On every other target
//! this script does nothing.
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The programs that get a resource, with the description each carries.
fn programs() -> Vec<(&'static str, &'static str)> {
    let mut bins = vec![("piiscrub-rs", "PII Scrubber, Rust edition: command line")];
    if env::var_os("CARGO_FEATURE_LLM").is_some() {
        bins.push((
            "piiscrub-rs-llm",
            "PII Scrubber, Rust edition: command line with the LLM second pass",
        ));
    }
    if env::var_os("CARGO_FEATURE_GUI").is_some() {
        bins.push(("piiscrub-rs-gui", "PII Scrubber, Rust edition: window"));
    }
    bins
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let version = env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    for (bin, description) in programs() {
        let rc = out.join(format!("{bin}.rc"));
        let res = out.join(format!("{bin}.res"));
        fs::write(&rc, resource_script(bin, description, &version)).expect("write the .rc file");
        compile(&rc, &res, &out);
        println!("cargo:rustc-link-arg-bin={bin}={}", res.display());
    }
}

/// Run `zig rc`. Zig's caches go under `OUT_DIR` unless the caller set them, so the
/// build writes nothing outside the target folder.
fn compile(rc: &Path, res: &Path, out: &Path) {
    let mut cmd = Command::new("zig");
    cmd.arg("rc").arg("/fo").arg(res).arg(rc);
    for var in ["ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR"] {
        if env::var_os(var).is_none() {
            cmd.env(var, out.join("zig-cache"));
        }
    }
    match cmd.status() {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("`zig rc` failed ({s}) while making the Windows version resource"),
        Err(e) => panic!(
            "cannot run `zig rc` ({e}): the Windows build needs the Zig toolchain on PATH; \
             build with tools/build-windows.sh"
        ),
    }
}

/// The `VERSIONINFO` resource. Numbers are written out, so no Windows header is needed.
fn resource_script(bin: &str, description: &str, version: &str) -> String {
    let mut nums: Vec<u32> = version
        .split(['.', '-', '+'])
        .take(3)
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    nums.resize(4, 0);
    let numeric = nums
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let q = |s: &str| s.replace('"', "\"\"");
    format!(
        r#"1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEFLAGSMASK 0x3F
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{bin}"
      VALUE "OriginalFilename", "{bin}.exe"
      VALUE "ProductName", "PII Scrubber (Rust edition)"
      VALUE "ProductVersion", "{version}"
      VALUE "LegalCopyright", "MIT licence"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        description = q(description),
        version = q(version),
        bin = q(bin),
    )
}
