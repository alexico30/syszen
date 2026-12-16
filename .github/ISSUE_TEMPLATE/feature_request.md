---
name: Feature Request
about: Propose a new causal sensor, governor rule, or CLI/Cockpit improvement
title: "[Feature]: "
labels: enhancement
---

### Problem / Workload
What workload or bottleneck are you experiencing (e.g., shader compilation, NVMe pressure, hybrid P+E core scheduling)?

### Proposed Solution
Describe the signal source (`/proc`, `/sys`, ETW/Win32), decision rule, and RAII rollback boundary.

### Zero-Crate Check
Can this be implemented cleanly using pure Rust `std` + direct OS syscalls without external crates?
