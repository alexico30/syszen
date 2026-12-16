## Summary
<!-- What changed and why? -->

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `RUSTFLAGS="-D warnings" cargo test --all-targets --locked`
- [ ] Verified RAII rollback / zero leftover cgroup or helper mutations

## Branch Target
- [ ] `main` (Universal Linux)
- [ ] `windows` (Native Win32)
