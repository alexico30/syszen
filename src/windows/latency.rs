use super::ffi::*;
use super::power::TimerResolutionGuard;
use crate::config::Config;
use std::io;
use std::ptr;

#[derive(Debug, Clone)]
pub struct LatencyResult {
    pub iters: usize,
    pub high_res_timer: bool,
    pub timer_1ms: bool,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub p99_9_us: u64,
    pub max_us: u64,
    pub over_500us: usize,
    pub over_1000us: usize,
}

pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

fn qpc() -> i64 {
    let mut c = 0i64;
    unsafe { QueryPerformanceCounter(&mut c) };
    c
}

fn qpf() -> i64 {
    let mut f = 1i64;
    unsafe { QueryPerformanceFrequency(&mut f) };
    f.max(1)
}

pub fn run_latency(cfg: &Config) -> io::Result<LatencyResult> {
    let mut high_res = true;
    let raw = unsafe {
        CreateWaitableTimerExW(
            ptr::null(),
            ptr::null(),
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
            TIMER_ALL_ACCESS,
        )
    };
    let timer = if let Some(h) = OwnedHandle::from_raw(raw) {
        h
    } else {
        high_res = false;
        let fallback =
            unsafe { CreateWaitableTimerExW(ptr::null(), ptr::null(), 0, TIMER_ALL_ACCESS) };
        OwnedHandle::from_raw(fallback).ok_or_else(last_os_error)?
    };

    let _guard = if cfg.enable_dma_latency {
        TimerResolutionGuard::one_ms().ok()
    } else {
        None
    };
    let timer_1ms = _guard.is_some();

    let freq = qpf() as f64;
    let total_iters = 2_000usize;
    let warmup = 100usize;
    let mut samples = Vec::with_capacity(total_iters);
    let due_rel: i64 = -10_000; // 1 ms in 100 ns units

    for i in 0..(warmup + total_iters) {
        let start = qpc();
        if unsafe { SetWaitableTimer(timer.as_raw(), &due_rel, 0, None, ptr::null_mut(), 0) } == 0 {
            return Err(last_os_error());
        }
        unsafe { WaitForSingleObject(timer.as_raw(), INFINITE) };
        let elapsed_us = (((qpc() - start) as f64 / freq) * 1_000_000.0).round() as u64;
        if i >= warmup {
            samples.push(elapsed_us.saturating_sub(1_000));
        }
    }

    samples.sort_unstable();
    let over_500us = samples.iter().filter(|&&v| v > 500).count();
    let over_1000us = samples.iter().filter(|&&v| v > 1000).count();
    Ok(LatencyResult {
        iters: total_iters,
        high_res_timer: high_res,
        timer_1ms,
        min_us: samples.first().copied().unwrap_or(0),
        p50_us: percentile(&samples, 50.0),
        p95_us: percentile(&samples, 95.0),
        p99_us: percentile(&samples, 99.0),
        p99_9_us: percentile(&samples, 99.9),
        max_us: samples.last().copied().unwrap_or(0),
        over_500us,
        over_1000us,
    })
}

pub fn measure_timer_5ms_us(iters: usize) -> io::Result<Vec<u64>> {
    let raw = unsafe {
        CreateWaitableTimerExW(
            ptr::null(),
            ptr::null(),
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
            TIMER_ALL_ACCESS,
        )
    };
    let timer = if let Some(h) = OwnedHandle::from_raw(raw) {
        h
    } else {
        let fb = unsafe { CreateWaitableTimerExW(ptr::null(), ptr::null(), 0, TIMER_ALL_ACCESS) };
        OwnedHandle::from_raw(fb).ok_or_else(last_os_error)?
    };
    let _guard = TimerResolutionGuard::one_ms().ok();
    let freq = qpf() as f64;
    let due_rel: i64 = -50_000; // 5 ms in 100 ns units
    let warmup = 20usize;
    let mut out = Vec::with_capacity(iters);
    for i in 0..(warmup + iters) {
        let start = qpc();
        if unsafe { SetWaitableTimer(timer.as_raw(), &due_rel, 0, None, ptr::null_mut(), 0) } == 0 {
            return Err(last_os_error());
        }
        unsafe { WaitForSingleObject(timer.as_raw(), INFINITE) };
        let elapsed_us = (((qpc() - start) as f64 / freq) * 1_000_000.0).round() as u64;
        if i >= warmup {
            out.push(elapsed_us.saturating_sub(5_000));
        }
    }
    out.sort_unstable();
    Ok(out)
}
