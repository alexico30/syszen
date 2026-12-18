use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::OnceLock;

const MAX_CPUS: usize = 128;

// IRQ controller names whose activity matters for latency steering. Matched
// as whole words only: a plain "xe" substring also matched "xen" and "exec".
const INTERESTING_IRQ_TOKENS: [&str; 9] = [
    "nvme", "amdgpu", "nvidia", "i915", "xe", "xhci", "igc", "r8169", "iwlwifi",
];

#[derive(Debug, Clone)]
pub struct CpuTopology {
    pub siblings: [u128; MAX_CPUS],
    pub l3_domain: [u128; MAX_CPUS],
    pub capacity: [u16; MAX_CPUS],
    pub online_mask: u128,
    pub physical_cores: usize,
    pub has_hybrid: bool,
    pub has_multi_l3: bool,
}

impl Default for CpuTopology {
    fn default() -> Self {
        Self {
            siblings: [0; MAX_CPUS],
            l3_domain: [0; MAX_CPUS],
            capacity: [1024; MAX_CPUS],
            online_mask: 0,
            physical_cores: 1,
            has_hybrid: false,
            has_multi_l3: false,
        }
    }
}

pub fn parse_cpulist_mask(s: &str) -> u128 {
    let mut mask = 0u128;
    for part in s.trim().split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a_s, b_s)) = p.split_once('-') {
            if let (Ok(a), Ok(b)) = (a_s.trim().parse::<usize>(), b_s.trim().parse::<usize>()) {
                for cpu in a..=b.min(MAX_CPUS - 1) {
                    mask |= 1u128 << cpu;
                }
            }
        } else if let Ok(cpu) = p.parse::<usize>() {
            if cpu < MAX_CPUS {
                mask |= 1u128 << cpu;
            }
        }
    }
    mask
}

pub fn format_cpulist(mask: u128) -> String {
    let mut out = String::with_capacity(32);
    let mut i = 0usize;
    let mut first = true;
    while i < MAX_CPUS {
        if (mask >> i) & 1 == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i + 1 < MAX_CPUS && ((mask >> (i + 1)) & 1) == 1 {
            i += 1;
        }
        let end = i;
        if !first {
            out.push(',');
        }
        first = false;
        use std::fmt::Write;
        if start == end {
            let _ = write!(out, "{start}");
        } else {
            let _ = write!(out, "{start}-{end}");
        }
        i += 1;
    }
    out
}

fn read_small(path: &PathBuf, buf: &mut String) -> bool {
    buf.clear();
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    f.read_to_string(buf).is_ok()
}

pub fn cached_topology() -> &'static CpuTopology {
    // The topology is read once per process lifetime. CPU hotplug only
    // changes the online mask, and every caller reads that live from
    // /sys/devices/system/cpu/online; re-reading the whole topology on
    // hotplug would add sysfs churn for a desktop governor.
    static TOPO: OnceLock<CpuTopology> = OnceLock::new();
    TOPO.get_or_init(|| {
        let mut topo = CpuTopology::default();
        let mut buf = String::with_capacity(128);
        let online_p = PathBuf::from("/sys/devices/system/cpu/online");
        if read_small(&online_p, &mut buf) {
            topo.online_mask = parse_cpulist_mask(&buf);
        }
        if topo.online_mask == 0 {
            let n = std::thread::available_parallelism()
                .map_or(4, |p| p.get())
                .min(MAX_CPUS);
            topo.online_mask = if n == 128 {
                u128::MAX
            } else {
                (1u128 << n) - 1
            };
        }

        let mut min_cap = u16::MAX;
        let mut max_cap = 0u16;
        let mut unique_sibs = 0usize;
        let mut seen_sib_mask = 0u128;
        let mut first_l3 = 0u128;

        for cpu in 0..MAX_CPUS {
            if (topo.online_mask >> cpu) & 1 == 0 {
                continue;
            }
            let base = format!("/sys/devices/system/cpu/cpu{cpu}");
            let sib_p = PathBuf::from(format!("{base}/topology/thread_siblings_list"));
            let sib = if read_small(&sib_p, &mut buf) {
                parse_cpulist_mask(&buf)
            } else {
                1u128 << cpu
            };
            topo.siblings[cpu] = sib.max(1u128 << cpu);
            if (seen_sib_mask >> cpu) & 1 == 0 {
                unique_sibs += 1;
                seen_sib_mask |= topo.siblings[cpu];
            }

            let l3_p = PathBuf::from(format!("{base}/cache/index3/shared_cpu_list"));
            let l3 = if read_small(&l3_p, &mut buf) {
                parse_cpulist_mask(&buf)
            } else {
                topo.online_mask
            };
            topo.l3_domain[cpu] = l3;
            if first_l3 == 0 {
                first_l3 = l3;
            } else if l3 != first_l3 && l3 != 0 {
                topo.has_multi_l3 = true;
            }

            let cap_p = PathBuf::from(format!("{base}/cpu_capacity"));
            let cppc_p = PathBuf::from(format!("{base}/acpi_cppc/highest_perf"));
            if read_small(&cap_p, &mut buf) || read_small(&cppc_p, &mut buf) {
                // Only CPUs that actually expose a capacity take part in
                // hybrid detection. A missing file is not a capacity of
                // 1024: counting it as one fakes a wide topology spread and
                // misclassifies plain CPUs as E-cores.
                if let Ok(cap) = buf.trim().parse::<u16>() {
                    topo.capacity[cpu] = cap;
                    if cap < min_cap {
                        min_cap = cap;
                    }
                    if cap > max_cap {
                        max_cap = cap;
                    }
                }
            }
        }
        topo.physical_cores = unique_sibs.max(1);
        topo.has_hybrid = max_cap > min_cap && (max_cap - min_cap) >= (max_cap / 8);
        topo
    })
}

// Parses /proc/interrupts for the devices whose IRQ activity matters for
// latency steering. Returns the CPU order listed in the header line: the
// header only lists online CPUs, so column N is not necessarily CPU N and a
// linear index would attribute offline-shifted interrupts to the wrong CPU.
fn accumulate_interesting_irqs(text: &str, cur: &mut [u64; MAX_CPUS]) -> Vec<usize> {
    let mut header_order: Vec<usize> = Vec::with_capacity(MAX_CPUS);
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            for token in line.split_ascii_whitespace() {
                let trimmed = token.trim_start_matches("CPU");
                let Ok(cpu) = trimmed.parse::<usize>() else {
                    continue;
                };
                if cpu < MAX_CPUS {
                    header_order.push(cpu);
                }
            }
            continue;
        }
        // A device name must START with the token and continue with a
        // digit, '_' or '-' (or end there): "nvme0q1", "xhci_hcd", "xe0"
        // match, while "xen" and "exec" do not. Plain substring matching
        // caught those and polluted the hot-CPU mask.
        let lower = line.to_ascii_lowercase();
        let interesting = lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .any(|word| {
                INTERESTING_IRQ_TOKENS.iter().any(|token| {
                    word.strip_prefix(token).is_some_and(|rest| {
                        rest.is_empty()
                            || rest
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_digit() || c == '_' || c == '-')
                    })
                })
            });
        if !interesting {
            continue;
        }
        let mut it = line.split_ascii_whitespace();
        let _irq = it.next();
        for &cpu in header_order.iter() {
            let Some(tok) = it.next() else { break };
            if let Ok(v) = tok.parse::<u64>() {
                cur[cpu] = cur[cpu].saturating_add(v);
            }
        }
    }
    header_order
}

pub struct IrqMonitor {
    prev_counts: [u64; MAX_CPUS],
    prev_ms: u64,
    last_hot_mask: u128,
    scratch: String,
    initialized: bool,
}

impl Default for IrqMonitor {
    fn default() -> Self {
        Self {
            prev_counts: [0; MAX_CPUS],
            prev_ms: 0,
            last_hot_mask: 0,
            scratch: String::with_capacity(8192),
            initialized: false,
        }
    }
}

impl IrqMonitor {
    pub fn hot_mask(&mut self, now_ms: u64, online_mask: u128) -> u128 {
        if self.initialized && now_ms.saturating_sub(self.prev_ms) < 25_000 {
            return self.last_hot_mask;
        }
        self.scratch.clear();
        let Ok(mut f) = File::open("/proc/interrupts") else {
            return self.last_hot_mask;
        };
        if f.read_to_string(&mut self.scratch).is_err() {
            return self.last_hot_mask;
        }
        let n_online = online_mask.count_ones() as usize;
        if n_online == 0 {
            return 0;
        }
        let mut cur = [0u64; MAX_CPUS];
        let header_order = accumulate_interesting_irqs(&self.scratch, &mut cur);
        let header_cpus = header_order.len().min(MAX_CPUS);
        let dt_s = now_ms.saturating_sub(self.prev_ms) as f64 / 1000.0;
        let mut hot = 0u128;
        if self.initialized && dt_s >= 1.0 {
            let mut rates = [0u64; MAX_CPUS];
            let mut n_rates = 0usize;
            // Iterate the header order, not 0..header_cpus: with an offline
            // CPU in the middle the count and the highest CPU index differ.
            for &cpu in header_order.iter().take(header_cpus) {
                if ((online_mask >> cpu) & 1) == 1 {
                    let r = (cur[cpu].saturating_sub(self.prev_counts[cpu]) as f64 / dt_s) as u64;
                    rates[cpu] = r;
                    n_rates += 1;
                }
            }
            let mut sorted: Vec<u64> = header_order
                .iter()
                .take(header_cpus)
                .copied()
                .filter(|&c| ((online_mask >> c) & 1) == 1)
                .map(|c| rates[c])
                .collect();
            sorted.sort_unstable();
            let med = if n_rates > 0 {
                sorted[sorted.len() / 2]
            } else {
                0
            };
            let thresh = 2_000u64.max(med.saturating_mul(4));
            for &cpu in header_order.iter().take(header_cpus) {
                if rates[cpu] > thresh {
                    hot |= 1u128 << cpu;
                }
            }
        }
        self.prev_counts = cur;
        self.prev_ms = now_ms;
        self.initialized = true;
        self.last_hot_mask = hot;
        hot
    }
}

/// Computes a quarter-size background `cpuset` mask for housekeeping work
/// such as RPS steering. Returns 0 if fewer than 4 CPUs are effective.
pub fn pick_bg_cpumask(
    topo: &CpuTopology,
    effective_mask: u128,
    fg_hot_mask: u128,
    irq_hot_mask: u128,
) -> (u128, i32) {
    let n = effective_mask.count_ones() as usize;
    pick_bg_cpumask_with_target(
        topo,
        effective_mask,
        fg_hot_mask,
        irq_hot_mask,
        n.div_ceil(4).max(2).min(n / 2),
    )
}

/// Computes a background `cpuset` mask with an explicit logical-CPU target.
/// The caller owns the dose policy; this function only ranks CPUs away from
/// foreground-hot cores, their SMT siblings and IRQ-hot cores. Returns 0 if
/// fewer than 4 CPUs are effective or the target has no throughput floor.
pub fn pick_bg_cpumask_with_target(
    topo: &CpuTopology,
    effective_mask: u128,
    fg_hot_mask: u128,
    irq_hot_mask: u128,
    target: usize,
) -> (u128, i32) {
    let n = effective_mask.count_ones() as usize;
    if n < 4 || target < 2 {
        return (0, 0);
    }
    let k = target.min(n);
    let mut fg_sib_mask = 0u128;
    let mut fg_l3_mask = 0u128;
    for cpu in 0..MAX_CPUS {
        if ((fg_hot_mask >> cpu) & 1) == 1 {
            fg_sib_mask |= topo.siblings[cpu];
            fg_l3_mask |= topo.l3_domain[cpu];
        }
    }
    let max_cap = topo.capacity.iter().copied().max().unwrap_or(1024);

    let mut chosen = 0u128;
    let mut total_score = 0i32;
    for _ in 0..k {
        let mut best_cpu = None;
        let mut best_score = i32::MAX;
        for cpu in 0..MAX_CPUS {
            let bit = 1u128 << cpu;
            if (effective_mask & bit) == 0 || (chosen & bit) != 0 {
                continue;
            }
            let mut s = 0i32;
            if (fg_hot_mask & bit) != 0 {
                s += 100;
            } else if (fg_sib_mask & bit) != 0 {
                s += 60;
            }
            if (irq_hot_mask & bit) != 0 {
                s += 70;
            }
            if topo.has_multi_l3 {
                if (fg_l3_mask & bit) != 0 {
                    s += 30;
                } else {
                    s -= 30;
                }
            }
            if cpu == 0 {
                s += 25;
            }
            if topo.has_hybrid {
                if topo.capacity[cpu] + (max_cap / 8) < max_cap {
                    s -= 40;
                } else {
                    s += 20;
                }
            }
            // Spread across physical cores first. Preferring an SMT pair
            // concentrates all background work on one core and makes the
            // second monitor and alt-tab unusable; fill siblings of cold
            // cores only after distinct cold cores are exhausted.
            if (chosen & topo.siblings[cpu]) != 0 && (fg_sib_mask & bit) == 0 {
                s += 35;
            }
            if s < best_score {
                best_score = s;
                best_cpu = Some(cpu);
            }
        }
        if let Some(c) = best_cpu {
            chosen |= 1u128 << c;
            total_score += best_score;
        }
    }
    (chosen, total_score)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irq_columns_follow_the_header_when_a_cpu_is_offline() {
        // CPU1 is offline, so the header lists CPU0, CPU2, CPU3 while the
        // data rows have exactly three columns. A linear index would credit
        // CPU2's interrupts to CPU1 and CPU3's to CPU2.
        let text = "           CPU0       CPU2       CPU3\n  96:       100        700        900   PCI-MSI  nvme0q0\n";
        let mut cur = [0u64; MAX_CPUS];
        let order = accumulate_interesting_irqs(text, &mut cur);
        assert_eq!(order, vec![0, 2, 3]);
        assert_eq!(cur[0], 100);
        assert_eq!(cur[1], 0);
        assert_eq!(cur[2], 700);
        assert_eq!(cur[3], 900);
    }

    #[test]
    fn irq_tokens_match_whole_words_only() {
        // "exec" and "xen" used to match the bare "xe" needle. Real device
        // names continue with a digit or '_' ("nvme0q1", "xe0"), which must
        // still match.
        let text = "  CPU0\n 12: 5 PCI-MSI exec-thing\n 13: 7 PCI-MSI xen-platform\n 14: 9 PCI-MSI xe0\n 15: 11 PCI-MSI nvme0q1\n";
        let mut cur = [0u64; MAX_CPUS];
        accumulate_interesting_irqs(text, &mut cur);
        assert_eq!(cur[0], 20);
    }

    #[test]
    fn cpulist_roundtrip_parses_ranges() {
        let m = parse_cpulist_mask("0-3,8,10-11");
        assert_eq!(m.count_ones(), 7);
        assert_eq!(format_cpulist(m), "0-3,8,10-11");
    }

    #[test]
    fn bg_mask_avoids_fg_hot_and_irq_hot_on_7800x3d() {
        let mut topo = CpuTopology {
            online_mask: 0xFFFF, // 16 CPUs (0..15)
            physical_cores: 8,
            ..CpuTopology::default()
        };
        for c in 0..8 {
            let sib = (1u128 << c) | (1u128 << (c + 8));
            topo.siblings[c] = sib;
            topo.siblings[c + 8] = sib;
            topo.l3_domain[c] = 0xFFFF;
            topo.l3_domain[c + 8] = 0xFFFF;
        }
        // Game runs on cores 1 & 2 (plus SMT 9 & 10), NVMe IRQs on 11 & 13
        let fg_hot = (1u128 << 1) | (1u128 << 2);
        let irq_hot = (1u128 << 11) | (1u128 << 13);
        let (bg, _) = pick_bg_cpumask(&topo, topo.online_mask, fg_hot, irq_hot);
        assert_eq!(bg.count_ones(), 4);
        assert_eq!(bg & fg_hot, 0, "must exclude fg hot CPUs");
        assert_eq!(
            bg & ((1u128 << 9) | (1u128 << 10)),
            0,
            "must avoid fg SMT siblings"
        );
        assert_eq!(bg & irq_hot, 0, "must avoid IRQ hot CPUs");
        let physical = (0..8)
            .filter(|core| bg & ((1u128 << core) | (1u128 << (core + 8))) != 0)
            .count();
        assert!(physical >= 3, "mask must not collapse onto one SMT pair");
        let (wide, _) = pick_bg_cpumask_with_target(&topo, topo.online_mask, fg_hot, irq_hot, 8);
        assert_eq!(wide.count_ones(), 8);
        assert_eq!(wide & fg_hot, 0);
        assert_eq!(wide & ((1u128 << 9) | (1u128 << 10)), 0);
        assert_eq!(wide & irq_hot, 0);
        // Small machine (<4 CPUs) -> graceful no-op
        assert_eq!(pick_bg_cpumask(&topo, 0b11, 1, 0).0, 0);
    }

    #[test]
    fn hybrid_cpu_prefers_ecores_for_background() {
        let mut topo = CpuTopology {
            online_mask: 0xFF, // 4 P-cores (0..3 cap 1024), 4 E-cores (4..7 cap 512)
            has_hybrid: true,
            ..CpuTopology::default()
        };
        for c in 0..8 {
            topo.siblings[c] = 1u128 << c;
            topo.capacity[c] = if c < 4 { 1024 } else { 512 };
        }
        let (bg, _) = pick_bg_cpumask(&topo, topo.online_mask, 0b01, 0);
        assert_eq!(bg.count_ones(), 2);
        assert_eq!(bg & 0x0F, 0, "must pick E-cores (4..7) over P-cores");
    }
}
