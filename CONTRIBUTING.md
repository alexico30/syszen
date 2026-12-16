# Contributing to `syszen`

Thank you for helping improve `syszen`!

## Architectural Principles

1. **Zero external crates (`pure std`):** All production targets compile strictly with Rust `std` and explicit Linux/Win32 FFI (`cargo build --release --offline --locked`). Do not introduce `Cargo.toml` dependencies.
2. **Causal & non-destructive actuation:** Never add `drop_caches`, `swapoff`, or unconditional `SIGKILL` heuristics. Every tuning change (cgroup weights, `cpuset.cpus`, `cpu_dma_latency`, `pp_power_profile_mode`, Win32 priority/timer resolution) must roll back via RAII guards on exit or daemon disruption.
3. **Minimal footprint:** Keep per-tick allocations minimal, reuse scratch buffers, and verify daemon memory usage (`RSS`).

## Development Workflow

```bash
# Format, lint cleanly, and run all unit + integration tests
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo test --all-targets --locked
```

Before opening a Pull Request:
- Note which branch you are targeting (`main` for portable Linux, `windows` for native Win32, `my-pc` stays aligned with Anton's hardware profile).
- Include `syszen report` or `cargo test --all-targets --locked` output if fixing a bug or kernel compatibility quirk.
