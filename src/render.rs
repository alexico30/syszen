use crate::state::{find_f64, find_i64, find_object, find_str, find_u64, parse_shares_7};
use crate::stutter::StutterShares;

#[derive(Debug, Clone, Copy)]
pub struct UiStyle {
    pub color: bool,
    pub unicode: bool,
    pub width: usize,
}

impl UiStyle {
    pub fn detect() -> Self {
        let color = is_stdout_tty()
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("CLICOLOR").as_deref() != Ok("0");
        let dumb = std::env::var("TERM").as_deref() == Ok("dumb");
        Self {
            color,
            unicode: !dumb,
            width: terminal_width(),
        }
    }
}

#[cfg(target_os = "linux")]
pub fn is_stdout_tty() -> bool {
    crate::sys::stdout_is_tty()
}

#[cfg(not(target_os = "linux"))]
pub fn is_stdout_tty() -> bool {
    std::env::var_os("WT_SESSION").is_some() || std::env::var_os("TERM").is_some()
}

pub fn terminal_width() -> usize {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct Winsize {
            ws_row: u16,
            ws_col: u16,
            ws_xpixel: u16,
            ws_ypixel: u16,
        }
        extern "C" {
            fn ioctl(fd: i32, req: u64, ...) -> i32;
        }
        let mut ws = Winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { ioctl(1, 0x5413, &mut ws) } == 0 && ws.ws_col >= 40 {
            return usize::from(ws.ws_col);
        }
    }
    if let Ok(cols) = std::env::var("COLUMNS") {
        if let Ok(w) = cols.trim().parse::<usize>() {
            if w >= 40 {
                return w;
            }
        }
    }
    80
}

pub fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Counts visible column width ignoring ANSI SGR escape sequences.
pub fn visible_width(s: &str) -> usize {
    let mut w = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            if ch == 'm' {
                in_esc = false;
            }
            continue;
        }
        if ch == '\x1b' {
            in_esc = true;
            continue;
        }
        w += 1;
    }
    w
}

pub fn sparkline(values: &[f64], max_scale: f64, width: usize, unicode: bool) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    const ASCII: [char; 8] = ['.', ':', '-', '=', '+', '*', '#', '%'];
    let glyphs = if unicode { &BLOCKS } else { &ASCII };
    if width == 0 {
        return String::new();
    }
    let scale = max_scale.max(1e-6);
    let mut out = String::with_capacity(width);
    let pad = width.saturating_sub(values.len());
    for _ in 0..pad {
        out.push(glyphs[0]);
    }
    let slice = if values.len() > width {
        &values[values.len() - width..]
    } else {
        values
    };
    for &v in slice {
        let ratio = if v.is_finite() {
            (v / scale).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let idx = ((ratio * 7.0).round() as usize).min(7);
        out.push(glyphs[idx]);
    }
    out
}

pub fn bar(ratio: f64, width: usize, color: bool, unicode: bool) -> String {
    let r = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let fill = (r * width as f64).round() as usize;
    let empty = width.saturating_sub(fill);
    let (f_ch, e_ch) = if unicode { ("█", "░") } else { ("#", "-") };
    let filled = f_ch.repeat(fill);
    let unfilled = e_ch.repeat(empty);
    let colored_fill = if !color {
        filled
    } else if r >= 0.85 {
        paint(true, "31", &filled)
    } else if r >= 0.65 {
        paint(true, "33", &filled)
    } else {
        paint(true, "36", &filled)
    };
    format!("{colored_fill}{unfilled} {:>3.0}%", r * 100.0)
}

pub fn dna_bar(shares: &StutterShares, width: usize, color: bool, unicode: bool) -> String {
    if width == 0 {
        return String::new();
    }
    let codes = ["36", "33", "35", "34", "31", "93", "91"];
    let glyph = if unicode { "█" } else { "#" };
    let unk_glyph = if unicode { "░" } else { "." };

    let mut counts = [0usize; 7];
    let mut used = 0usize;
    for i in 0..7 {
        let c = (shares.shares[i] * width as f64).round() as usize;
        let clamped = c.min(width.saturating_sub(used));
        counts[i] = clamped;
        used += clamped;
    }
    let unk = width.saturating_sub(used);

    let mut out = String::with_capacity(width * 3 + 64);
    for (i, &c) in counts.iter().enumerate() {
        if c > 0 {
            if color {
                out.push_str("\x1b[");
                out.push_str(codes[i]);
                out.push('m');
            }
            for _ in 0..c {
                out.push_str(glyph);
            }
            if color {
                out.push_str("\x1b[0m");
            }
        }
    }
    if unk > 0 {
        if color {
            out.push_str("\x1b[90m");
        }
        for _ in 0..unk {
            out.push_str(unk_glyph);
        }
        if color {
            out.push_str("\x1b[0m");
        }
    }
    out
}

pub fn print_policy_memory_panel(
    store: &crate::profile::ProfileStore,
    filter: &str,
    json: bool,
    now_u: u64,
    title: &str,
) -> i32 {
    if json {
        println!("{}", store.policy_json(now_u));
        return 0;
    }
    for row in policy_memory_lines(store, filter, now_u, title, UiStyle::detect()) {
        println!("{row}");
    }
    0
}

/// Builds the framed Policy Memory panel. Pure for the same reason as the
/// other renderers: the table format is a contract worth pinning.
pub fn policy_memory_lines(
    store: &crate::profile::ProfileStore,
    filter: &str,
    now_u: u64,
    title: &str,
    style: UiStyle,
) -> Vec<String> {
    let cells = store.policy_cells_for(filter);
    let mut lines = Vec::new();
    if cells.is_empty() {
        lines.push(
            "No causal policy outcomes learned yet (triggers after closed-loop verify)."
                .to_string(),
        );
    } else {
        for (app, c) in cells.iter().take(12) {
            lines.push(format!(
                "{:<16} {:<20} {:<16} mean={:+5.1}% [LCB {:+.1}..{:+.1}] p={:.0}% W={:.1} lvl={} [{}]",
                app,
                c.cause,
                c.action,
                c.mean_reward,
                c.lcb(),
                c.ucb(),
                c.p_success() * 100.0,
                c.weight,
                c.escalation_level,
                c.state_label(now_u)
            ));
        }
    }
    panel(
        title,
        &lines,
        style.width.clamp(84, 118),
        style.color,
        style.unicode,
    )
}

pub fn stutter_breakdown_lines(
    shares: &[f64; 7],
    unknown: f64,
    confidence: f64,
    bar_width: usize,
    color: bool,
    unicode: bool,
) -> Vec<String> {
    let mut sh = StutterShares {
        shares: *shares,
        unknown: unknown.clamp(0.0, 1.0),
        confidence: confidence.clamp(0.0, 1.0),
        ..Default::default()
    };
    let codes = ["36", "33", "35", "34", "31", "93", "91"];
    let mut out = Vec::new();
    let dna = dna_bar(&sh, bar_width.clamp(16, 48), color, unicode);
    out.push(format!(
        "DNA Bar  : [{dna}]  conf={:.0}%",
        sh.confidence * 100.0
    ));
    let mut order: Vec<(usize, f64)> = (0..7).map(|i| (i, sh.shares[i])).collect();
    order.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    for (idx, val) in order {
        if val < 0.01 {
            continue;
        }
        sh.dominant_idx = sh.dominant_idx.or(Some(idx));
        let lbl = paint(
            color,
            codes[idx],
            &format!("{:<24}", crate::stutter::CAUSES[idx]),
        );
        let mini = bar(val, 14, color, unicode);
        out.push(format!("  {lbl} {mini}"));
    }
    if sh.unknown >= 0.01 {
        let lbl = paint(color, "90", &format!("{:<24}", "unattributed"));
        let mini = bar(sh.unknown, 14, color, unicode);
        out.push(format!("  {lbl} {mini}"));
    }
    out
}

pub fn print_live_stutter_explain(raw: &str, json: bool) -> i32 {
    if json {
        println!("{}", raw.trim());
        return 0;
    }
    for row in live_stutter_explain_lines(raw, UiStyle::detect()) {
        println!("{row}");
    }
    0
}

/// Builds the framed live Stutter explain panel. Pure so the field layout
/// and the absent-value fallbacks can be asserted without a terminal.
pub fn live_stutter_explain_lines(raw: &str, style: UiStyle) -> Vec<String> {
    let shares = parse_shares_7(raw).unwrap_or([0.0; 7]);
    let unknown = find_f64(raw, "unknown").unwrap_or(1.0);
    let conf = find_f64(raw, "confidence").unwrap_or(0.0);
    let stall = find_f64(raw, "stall_ms").unwrap_or(0.0);
    let dom = find_str(raw, "dominant").unwrap_or_else(|| "clean".to_string());
    let mut lines = vec![format!(
        "Dominant : {}  (stall={:.2} ms)",
        paint(style.color, "1", &dom),
        stall
    )];
    if let Some(bb) = find_object(raw, "blackbox") {
        let target = find_str(bb, "target").unwrap_or_default();
        lines.push(format!(
            "Black box: {} (pid={}) peak={:.2} ms, {:.1}s ago",
            if target.is_empty() { "-" } else { &target },
            find_i64(bb, "target_pid").unwrap_or(0),
            find_f64(bb, "peak_stall_ms").unwrap_or(0.0),
            find_u64(bb, "peak_age_ms").unwrap_or(0) as f64 / 1000.0
        ));
        lines.push(format!(
            "Window   : {:.1}s, {} points, peak cause={}, conf={:.0}%",
            find_u64(bb, "window_ms").unwrap_or(0) as f64 / 1000.0,
            find_u64(bb, "points").unwrap_or(0),
            find_str(bb, "peak_cause").unwrap_or_else(|| "unattributed".to_string()),
            find_f64(bb, "peak_confidence").unwrap_or(0.0) * 100.0
        ));
    }
    if let Some(exp) = find_object(raw, "experiment") {
        let status = find_str(exp, "status").unwrap_or_else(|| "unknown".to_string());
        let verdict = match status.as_str() {
            "verifying" => "checking now",
            "rolled_back" => "rolled back",
            "completed" => "completed",
            other => other,
        };
        lines.push(format!(
            "Experiment: {} for {} [{}]",
            find_str(exp, "action").unwrap_or_else(|| "unknown".to_string()),
            find_str(exp, "app").unwrap_or_else(|| "-".to_string()),
            verdict
        ));
        lines.push(format!(
            "Result   : cause={}, stall {:.2} -> {} ms, reward {}, quality {:.0}%, {:.1}s ago",
            find_str(exp, "cause").unwrap_or_else(|| "unattributed".to_string()),
            find_f64(exp, "pre_stall_ms").unwrap_or(0.0),
            find_f64(exp, "post_stall_ms")
                .map(|value| format!("{value:.2}"))
                .unwrap_or_else(|| "?".to_string()),
            find_f64(exp, "reward_pct")
                .map(|value| format!("{value:+.1}%"))
                .unwrap_or_else(|| "pending".to_string()),
            find_f64(exp, "quality").unwrap_or(0.0) * 100.0,
            find_u64(exp, "age_ms").unwrap_or(0) as f64 / 1000.0
        ));
    }
    lines.extend(stutter_breakdown_lines(
        &shares,
        unknown,
        conf,
        28,
        style.color,
        style.unicode,
    ));
    panel(
        "syszen why [black box]",
        &lines,
        style.width.clamp(68, 96),
        style.color,
        style.unicode,
    )
}

pub fn try_print_stutter_dna_incident(raw: &str, style: UiStyle) -> bool {
    let Some(lines) = stutter_dna_incident_lines(raw, style) else {
        return false;
    };
    for row in lines {
        println!("{row}");
    }
    true
}

/// Builds the framed Stutter DNA panel, or `None` when the record is not a
/// Stutter DNA incident. Kept free of stdout so the rendering contract can
/// be tested without capturing a terminal.
pub fn stutter_dna_incident_lines(raw: &str, style: UiStyle) -> Option<Vec<String>> {
    if find_str(raw, "type").as_deref() != Some("stutter_dna") && parse_shares_7(raw).is_none() {
        return None;
    }
    let box_w = style.width.clamp(68, 96);
    let ts = find_u64(raw, "ts").unwrap_or(0);
    let mode = find_str(raw, "mode").unwrap_or_else(|| "unknown".into());
    let top = find_str(raw, "top_cause").unwrap_or_else(|| "unattributed".into());
    let dur_ms = find_u64(raw, "dur_ms").unwrap_or(0);
    let peak = find_f64(raw, "peak_stall_ms").unwrap_or(0.0);
    let conf = find_f64(raw, "confidence").unwrap_or(0.0);
    let tname = find_str(raw, "target_name").unwrap_or_default();
    let tpid = find_i64(raw, "target_pid").unwrap_or(0);
    let action = find_str(raw, "action");
    let outcome = find_f64(raw, "outcome_pct");
    let shares = parse_shares_7(raw).unwrap_or([0.0; 7]);
    let unk = find_f64(raw, "unknown").unwrap_or(0.0);

    let mut panel_lines = vec![
        format!(
            "Timestamp: {ts}   Mode: {mode}   Target: {} (pid={tpid})",
            if tname.is_empty() { "-" } else { &tname }
        ),
        format!(
            "Top Cause: {}   Duration: {dur_ms} ms   Peak Stall: {peak:.2} ms",
            paint(style.color, "1;33", &top)
        ),
    ];
    if let Some(act) = action {
        let outcome_str = match outcome {
            Some(pct) if pct >= 0.0 => {
                paint(style.color, "32", &format!("improved -{pct:.1}% stall"))
            }
            Some(pct) => paint(
                style.color,
                "31",
                &format!("worsened +{:.1}% (rolled back)", -pct),
            ),
            None => "verifying".to_string(),
        };
        panel_lines.push(format!("Action   : {act}  [{outcome_str}]"));
    }
    panel_lines.extend(stutter_breakdown_lines(
        &shares,
        unk,
        conf,
        28,
        style.color,
        style.unicode,
    ));
    Some(panel(
        "Stutter DNA Incident",
        &panel_lines,
        box_w,
        style.color,
        style.unicode,
    ))
}

pub fn print_stutter_rollup(lines: &[&str], target: Option<&str>, style: UiStyle) {
    for row in stutter_rollup_lines(lines, target, style) {
        println!("{row}");
    }
}

/// Aggregates Stutter DNA records into a session rollup, or an empty vector
/// when fewer than two matching incidents exist. Pure so the time-weighted
/// maths can be asserted directly.
pub fn stutter_rollup_lines(lines: &[&str], target: Option<&str>, style: UiStyle) -> Vec<String> {
    let filter_q = match target {
        None | Some("last") | Some("summary") => None,
        Some(q) => Some(q),
    };
    let mut agg = [0.0f64; 7];
    let mut agg_unk = 0.0f64;
    let mut agg_conf = 0.0f64;
    let mut total_w = 0.0f64;
    let mut dna_count = 0usize;
    for l in lines {
        if let Some(q) = filter_q {
            if !l.contains(q) {
                continue;
            }
        }
        if let Some(sh) = parse_shares_7(l) {
            let dur = find_u64(l, "dur_ms").unwrap_or(100).max(1) as f64;
            let peak = find_f64(l, "peak_stall_ms").unwrap_or(1.0).max(1.0);
            let w = dur * peak;
            for i in 0..7 {
                agg[i] += sh[i] * w;
            }
            agg_unk += find_f64(l, "unknown").unwrap_or(0.0) * w;
            agg_conf += find_f64(l, "confidence").unwrap_or(0.5) * w;
            total_w += w;
            dna_count += 1;
        }
    }
    if dna_count >= 2 && total_w > 0.0 {
        for slot in &mut agg {
            *slot /= total_w;
        }
        let mut rollup = stutter_breakdown_lines(
            &agg,
            agg_unk / total_w,
            agg_conf / total_w,
            28,
            style.color,
            style.unicode,
        );
        rollup.insert(
            0,
            format!("Time-weighted across {dna_count} Stutter DNA incidents"),
        );
        return panel(
            "Session Stutter DNA Rollup",
            &rollup,
            style.width.clamp(68, 96),
            style.color,
            style.unicode,
        );
    }
    Vec::new()
}

pub fn panel(
    title: &str,
    lines: &[String],
    width: usize,
    color: bool,
    unicode: bool,
) -> Vec<String> {
    let w = width.max(24);
    let inner = w.saturating_sub(4);
    let (tl, tr, bl, br, hz, vt) = if unicode {
        ("╭", "╮", "╰", "╯", "─", "│")
    } else {
        ("+", "+", "+", "+", "-", "|")
    };
    // A title longer than the box would push the top border past `width`,
    // breaking the alignment every other row keeps. Truncate it first.
    let clean_title = format!(" {title} ");
    let fitted_title = if visible_width(&clean_title) > inner {
        strip_ansi_truncate(&clean_title, inner)
    } else {
        clean_title
    };
    let title_vis = visible_width(&fitted_title).min(inner);
    let right_dash = w.saturating_sub(3 + title_vis);
    let top_title = if color {
        paint(true, "1;36", &fitted_title)
    } else {
        fitted_title
    };
    let mut out = Vec::with_capacity(lines.len() + 2);
    out.push(format!("{tl}{hz}{top_title}{}{tr}", hz.repeat(right_dash)));
    for line in lines {
        let vis = visible_width(line);
        if vis <= inner {
            let pad = " ".repeat(inner - vis);
            out.push(format!("{vt} {line}{pad} {vt}"));
        } else {
            let truncated: String = strip_ansi_truncate(line, inner);
            let pad = " ".repeat(inner.saturating_sub(visible_width(&truncated)));
            out.push(format!("{vt} {truncated}{pad} {vt}"));
        }
    }
    out.push(format!("{bl}{}{br}", hz.repeat(w.saturating_sub(2))));
    out
}

fn strip_ansi_truncate(s: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut vis = 0usize;
    let mut in_esc = false;
    let mut saw_ansi = false;
    for ch in s.chars() {
        if in_esc {
            out.push(ch);
            if ch == 'm' {
                in_esc = false;
            }
            continue;
        }
        if ch == '\x1b' {
            in_esc = true;
            saw_ansi = true;
            out.push(ch);
            continue;
        }
        if vis >= max_cols {
            break;
        }
        out.push(ch);
        vis += 1;
    }
    if saw_ansi {
        out.push_str("\x1b[0m");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_panel_alignment_widths_60_80_100() {
        for width in [60usize, 80, 100] {
            let lines = vec![
                format!(
                    "RAM  {}  {}",
                    bar(0.61, 10, true, true),
                    sparkline(&[1.0, 4.0, 8.0, 2.0], 10.0, 8, true)
                ),
                format!(
                    "DNA  {}",
                    dna_bar(&StutterShares::default(), 20, true, true)
                ),
            ];
            let rendered = panel("syszen", &lines, width, true, true);
            for row in rendered {
                assert_eq!(
                    visible_width(&row),
                    width,
                    "row width mismatch for {width}: {row}"
                );
            }
        }
    }

    #[test]
    fn visible_width_ignores_ansi_sequences() {
        assert_eq!(visible_width("plain"), 5);
        assert_eq!(visible_width("\x1b[31mred\x1b[0m"), 3);
        assert_eq!(visible_width(""), 0);
        // A truncated escape at the end is not counted as visible text.
        assert_eq!(visible_width("ab\x1b[3"), 2);
    }

    #[test]
    fn bar_clamps_out_of_range_and_non_finite_ratios() {
        assert_eq!(bar(2.0, 4, false, true), "████ 100%");
        assert_eq!(bar(-1.0, 4, false, true), "░░░░   0%");
        assert_eq!(bar(f64::NAN, 4, false, true), "░░░░   0%");
        // Zero-width bars still render the percentage without a byte of fill.
        assert_eq!(bar(0.5, 0, false, true), "  50%");
    }

    #[test]
    fn sparkline_ascii_and_width_clamping() {
        assert_eq!(sparkline(&[0.0, 10.0], 10.0, 2, false), ".%");
        // width smaller than the sample count keeps only the newest samples.
        assert_eq!(sparkline(&[0.0, 5.0, 10.0], 10.0, 2, true), "▅█");
        // width larger than the sample count left-pads with the lowest glyph.
        assert_eq!(sparkline(&[10.0], 10.0, 3, true), "▁▁█");
        assert_eq!(sparkline(&[1.0], 10.0, 0, true), "");
    }

    #[test]
    fn strip_ansi_truncate_keeps_reset_and_respects_width() {
        assert_eq!(strip_ansi_truncate("abcdef", 3), "abc");
        assert_eq!(strip_ansi_truncate("abcdef", 99), "abcdef");
        let coloured = strip_ansi_truncate("\x1b[32mabcdef\x1b[0m", 2);
        assert_eq!(visible_width(&coloured), 2);
        assert!(coloured.ends_with("\x1b[0m"));
    }

    #[test]
    fn dna_bar_distributes_width_and_marks_unknown() {
        use crate::stutter::StutterShares;
        let sh = StutterShares {
            shares: [0.5, 0.25, 0.0, 0.0, 0.0, 0.0, 0.0],
            unknown: 0.25,
            confidence: 1.0,
            ..Default::default()
        };
        // Without colour every cause shares one glyph, so the 75% attributed
        // share is eight filled cells and the unknown quarter is two dots.
        let ascii = dna_bar(&sh, 10, false, false);
        assert_eq!(ascii, "########..");
        assert_eq!(dna_bar(&sh, 0, false, false), "");
        // An all-unknown profile is all unknown glyphs.
        let all_unk = StutterShares {
            shares: [0.0; 7],
            unknown: 1.0,
            confidence: 0.0,
            ..Default::default()
        };
        assert_eq!(dna_bar(&all_unk, 4, false, true), "░░░░");
        // Colour output still has the exact visible width.
        assert_eq!(visible_width(&dna_bar(&sh, 6, true, false)), 6);
    }

    #[test]
    fn panel_frames_stay_aligned_with_wide_and_narrow_titles() {
        for width in [24usize, 68, 96, 120] {
            for unicode in [false, true] {
                let rows = panel(
                    "A deliberately long panel title that exceeds",
                    &[
                        "short".to_string(),
                        "x".repeat(width * 2),
                        "\x1b[31mred line\x1b[0m".to_string(),
                    ],
                    width,
                    false,
                    unicode,
                );
                assert_eq!(rows.len(), 5);
                let expected = visible_width(&rows[0]);
                for row in &rows {
                    assert_eq!(
                        visible_width(row),
                        expected,
                        "width {width} unicode {unicode}: {row:?}"
                    );
                }
            }
        }
        // width below the 24-column floor is raised to 24.
        let tiny = panel("t", &[], 4, false, false);
        assert_eq!(visible_width(&tiny[0]), visible_width(&tiny[1]));
    }

    #[test]
    fn stutter_breakdown_lists_only_significant_causes() {
        let lines = stutter_breakdown_lines(
            &[0.9, 0.0, 0.05, 0.05, 0.0, 0.0, 0.0],
            0.0,
            0.8,
            100,
            false,
            false,
        );
        // header + 3 non-trivial causes
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("DNA Bar"));
        assert!(lines[0].contains("conf=80%"));
        // the dominant cause is labelled with its real name
        assert!(lines.iter().any(|l| l.contains(crate::stutter::CAUSES[0])));
        // a tiny unknown share still produces an unattributed row
        let with_unk = stutter_breakdown_lines(
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            0.5,
            0.9,
            100,
            false,
            false,
        );
        assert!(with_unk.iter().any(|l| l.contains("unattributed")));
        // bar width is clamped into the documented 16..48 range
        let narrow = stutter_breakdown_lines(
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            0.0,
            0.5,
            0,
            false,
            false,
        );
        assert!(narrow[0].contains('['));
    }

    #[test]
    fn paint_is_plain_without_colour_and_wrapped_with_it() {
        assert_eq!(paint(false, "31", "x"), "x");
        assert_eq!(paint(true, "31", "x"), "\x1b[31mx\x1b[0m");
        assert_eq!(visible_width(&paint(true, "1;36", "abc")), 3);
    }

    #[test]
    fn sparkline_fixed_scale_bounded() {
        let sp = sparkline(&[0.0, 5.0, 10.0, 50.0, f64::NAN], 10.0, 5, true);
        assert_eq!(sp, "▁▅██▁");
    }

    fn plain_style(width: usize) -> UiStyle {
        UiStyle {
            color: false,
            unicode: true,
            width,
        }
    }

    fn dna_record(ts: u64, dur_ms: u64, peak: f64, action: &str) -> String {
        format!(
            r#"{{"type":"stutter_dna","ts":{ts},"mode":"gaming","reason":"stutter_dna","top_cause":"cpu_runqueue_contention","dur_ms":{dur_ms},"peak_stall_ms":{peak:.2},"confidence":0.79,"target_pid":4242,"target_name":"sober","shares":[0.95,0.0,0.0,0.0,0.0003,0.0,0.0],"unknown":0.0497,"action":{action},"outcome_pct":-12.5}}"#
        )
    }

    #[test]
    fn stutter_dna_incident_lines_reject_other_records_and_frame_ours() {
        assert!(stutter_dna_incident_lines("{\"mode\":\"gaming\"}", plain_style(80)).is_none());
        assert!(stutter_dna_incident_lines("", plain_style(80)).is_none());
        let raw = dna_record(1_700_000_000, 16_024, 14.52, "\"cpu_weight_clamp\"");
        let lines = stutter_dna_incident_lines(&raw, plain_style(80)).expect("dna record renders");
        let joined = lines.join("\n");
        assert!(joined.contains("Stutter DNA Incident"), "{joined}");
        assert!(joined.contains("Timestamp: 1700000000"), "{joined}");
        assert!(joined.contains("Mode: gaming"), "{joined}");
        assert!(joined.contains("Target: sober (pid=4242)"), "{joined}");
        assert!(joined.contains("Top Cause:"), "{joined}");
        assert!(joined.contains("cpu_runqueue_contention"), "{joined}");
        assert!(joined.contains("Duration: 16024 ms"), "{joined}");
        // The panel clips a long row, so assert the visible prefix only.
        assert!(joined.contains("Peak Stall: 14.52"), "{joined}");
        assert!(joined.contains("Action   :"), "{joined}");
        assert!(joined.contains("cpu_weight_clamp"), "{joined}");
        assert!(joined.contains("DNA Bar"), "{joined}");
        let width = visible_width(&lines[0]);
        for line in &lines {
            assert_eq!(
                visible_width(line),
                width,
                "panel frame stays aligned: {line}"
            );
        }
    }

    #[test]
    fn stutter_rollup_needs_two_incidents_and_respects_its_filter() {
        let one = dna_record(1, 1_000, 10.0, "null");
        assert!(stutter_rollup_lines(&[one.as_str()], None, plain_style(80)).is_empty());
        let a = dna_record(1, 1_000, 10.0, "null");
        let b = dna_record(2, 3_000, 20.0, "null");
        let lines = stutter_rollup_lines(&[a.as_str(), b.as_str()], None, plain_style(80));
        assert!(lines[0].contains("Session Stutter DNA Rollup"), "{lines:?}");
        assert!(
            lines[1].contains("Time-weighted across 2 Stutter DNA incidents"),
            "{lines:?}"
        );
        // A filter that matches nothing yields nothing.
        assert!(stutter_rollup_lines(
            &[a.as_str(), b.as_str()],
            Some("no-such-app"),
            plain_style(80)
        )
        .is_empty());
        // Both records name sober, so the filter matches both.
        let filtered =
            stutter_rollup_lines(&[a.as_str(), b.as_str()], Some("sober"), plain_style(80));
        assert!(
            filtered[1].contains("across 2 Stutter DNA incidents"),
            "{filtered:?}"
        );
    }

    #[test]
    fn live_stutter_explain_lines_fall_back_cleanly() {
        let lines = live_stutter_explain_lines("{}", plain_style(80));
        let joined = lines.join("\n");
        assert!(joined.contains("Dominant :"), "{joined}");
        assert!(joined.contains("clean"), "{joined}");
        assert!(
            !joined.contains("Black box"),
            "no blackbox block without data: {joined}"
        );
        let raw = r#"{"dominant":"cpu_runqueue_contention","stall_ms":12.5,"blackbox":{"target":"sober","target_pid":99,"peak_stall_ms":31.5,"peak_age_ms":4000,"window_ms":60000,"points":40,"peak_cause":"cpu_runqueue_contention","peak_confidence":0.81}}"#;
        let lines = live_stutter_explain_lines(raw, plain_style(80));
        let joined = lines.join("\n");
        assert!(
            joined.contains("Dominant : cpu_runqueue_contention"),
            "{joined}"
        );
        assert!(joined.contains("stall=12.50 ms"), "{joined}");
        assert!(joined.contains("Black box: sober (pid=99)"), "{joined}");
        assert!(joined.contains("Window   : 60.0s, 40 points"), "{joined}");
    }

    #[test]
    fn policy_memory_lines_report_absence_then_learned_cells() {
        let store = crate::profile::ProfileStore::default();
        let lines =
            policy_memory_lines(&store, "", 1_700_000_000, "Policy Memory", plain_style(100));
        let joined = lines.join("\n");
        assert!(joined.contains("Policy Memory"), "{joined}");
        assert!(
            joined.contains("No causal policy outcomes learned yet"),
            "{joined}"
        );

        let mut store = crate::profile::ProfileStore::default();
        for round in 0..3 {
            store.record_policy_outcome(
                "sober",
                "cpu_runqueue_contention",
                "cpu_weight_clamp",
                -12.5,
                0.9,
                1_700_000_000 + round,
            );
        }
        let lines = policy_memory_lines(
            &store,
            "sober",
            1_700_000_100,
            "Policy Memory",
            plain_style(100),
        );
        let joined = lines.join("\n");
        assert!(joined.contains("sober"), "{joined}");
        assert!(joined.contains("cpu_runqueue_contention"), "{joined}");
        // The panel clips a very long cell row, so assert the visible prefix.
        assert!(joined.contains("mean=-12.5%"), "{joined}");
        assert!(joined.contains("[LCB -"), "{joined}");
        assert!(joined.contains("p=21%"), "{joined}");
        assert!(
            !joined.contains("No causal policy outcomes learned yet"),
            "{joined}"
        );
        let filtered_out = policy_memory_lines(
            &store,
            "no-such-app",
            1_700_000_100,
            "Policy Memory",
            plain_style(100),
        );
        assert!(
            filtered_out
                .join("\n")
                .contains("No causal policy outcomes learned yet"),
            "{filtered_out:?}"
        );
    }
}
