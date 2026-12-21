<img src="assets/contribute.svg" width="100%" alt="Contributing">

[← syszen](README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# Contributing to `syszen`

Thank you for helping improve `syszen`!

## Architectural Principles

1. **Zero external crates (`pure std`):** All production targets compile strictly with Rust `std` and explicit Linux/Win32 FFI (`cargo build --release --offline --locked`). Do not introduce `Cargo.toml` dependencies.
2. **Causal & non-destructive actuation:** Never add `drop_caches`, `swapoff`, or unconditional `SIGKILL` heuristics. Every tuning change (cgroup weights, `cpuset.cpus`, `cpu_dma_latency`, `pp_power_profile_mode`, Win32 priority/timer resolution) must roll back via RAII guards on exit or daemon disruption.
3. **Minimal footprint:** Keep per-tick allocations minimal, reuse scratch buffers, and verify daemon memory usage (`RSS`).

## Development Workflow

CI and releases build with current stable Rust. No older MSRV is declared until a dedicated CI job actually builds with that toolchain.

```bash
# Format, lint cleanly, and run all unit + integration tests
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo test --all-targets --locked
```

Before opening a Pull Request:
- Note which branch you are targeting (`main` for portable Linux, `windows` for native Win32, `my-pc` stays aligned with Anton's hardware profile).
- Include `syszen report` or `cargo test --all-targets --locked` output if fixing a bug or kernel compatibility quirk.

## Versioning and Releases

- **Patch releases** (`1.0.1`, `1.0.2`, …) are for fixes, documentation, packaging, and installer polish without breaking config or CLI behavior.
- **Minor releases** (`1.1.0`, `1.2.0`, …) are for substantial features or behavior upgrades; fixes after a minor release continue as `1.1.1`, `1.2.1`, and so on.
- **Major releases** (`2.0.0`, …) are reserved for breaking config, CLI, protocol, or architecture changes.
- Common changes land in `main` first, then merge into `my-pc` and `windows` while preserving each branch overlay.
- Every release updates `Cargo.toml`/`Cargo.lock`, `CHANGELOG.md`, `.github/release-notes/vX.Y.Z.md`, README/assets version strings, and branch-specific version defaults (`packaging/arch/PKGBUILD`, `packaging/windows/build-release.ps1`).
- Before approval, verify the exact archive and system-install layouts locally where possible; CI repeats the Linux and Windows archive-layout smoke checks, and the release workflow verifies all three archives, branch overlays, binary versions, artifact count, and SHA-256 checksums before publishing. Build jobs run with read-only repository permissions; only the publish job receives `contents: write`.
- Passing checks does not by itself authorize publication. Push branches, create or push tags, and publish a GitHub Release only after explicit maintainer approval for that release. After approval, tag `my-pc` as `mypc-vX.Y.Z` and `windows` as `windows-vX.Y.Z`, push those tags first, then tag `main` as `vX.Y.Z` last; the `vX.Y.Z` tag publishes one GitHub Release with patch notes and Linux, `my-pc`, and Windows artifacts.
