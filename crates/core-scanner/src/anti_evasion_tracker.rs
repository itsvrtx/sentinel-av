use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TRACKED_PIDS: usize = 512;
const MAX_EVENTS_PER_PID: usize = 32;
/// Stateful correlation window across 4 hours (resists short 30s-60s sandbox sleep evasion).
const CORRELATION_WINDOW_SECS: u64 = 4 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorEventKind {
    FileDrop { path: String },
    RwxAllocation { region_base: usize },
    ExtendedSleep { delay_ms: u64 },
    LolbinSpawn { child_name: String },
}

#[derive(Debug, Clone)]
pub struct TrackedBehaviorEvent {
    pub timestamp_secs: u64,
    pub kind: BehaviorEventKind,
}

/// Long-window stateful behavioral tracker correlating staged drops, sleep evasion, and RWX allocations.
#[derive(Debug, Default)]
pub struct StatefulBehaviorTracker {
    per_pid: HashMap<u32, VecDeque<TrackedBehaviorEvent>>,
    insertion_order: VecDeque<u32>,
}

impl StatefulBehaviorTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_event(&mut self, pid: u32, timestamp_secs: u64, kind: BehaviorEventKind) {
        if !self.per_pid.contains_key(&pid) {
            if self.per_pid.len() >= MAX_TRACKED_PIDS {
                if let Some(evict_pid) = self.insertion_order.pop_front() {
                    self.per_pid.remove(&evict_pid);
                }
            }
            self.insertion_order.push_back(pid);
        }

        let events = self.per_pid.entry(pid).or_default();
        while let Some(front) = events.front() {
            if timestamp_secs.saturating_sub(front.timestamp_secs) > CORRELATION_WINDOW_SECS {
                events.pop_front();
            } else {
                break;
            }
        }
        if events.len() >= MAX_EVENTS_PER_PID {
            events.pop_front();
        }
        events.push_back(TrackedBehaviorEvent { timestamp_secs, kind });
    }

    /// Evaluates whether a PID exhibits delayed-execution / sleep-skipping anti-sandbox evasion.
    pub fn check_sleep_evasion_correlation(&self, pid: u32, now_secs: u64) -> Option<String> {
        let events = self.per_pid.get(&pid)?;
        let mut saw_staging = false;
        let mut saw_long_sleep = false;
        let mut saw_post_sleep_exec = false;

        for ev in events {
            if now_secs.saturating_sub(ev.timestamp_secs) > CORRELATION_WINDOW_SECS {
                continue;
            }
            match &ev.kind {
                BehaviorEventKind::FileDrop { .. } | BehaviorEventKind::RwxAllocation { .. } => {
                    if saw_long_sleep {
                        saw_post_sleep_exec = true;
                    } else {
                        saw_staging = true;
                    }
                }
                BehaviorEventKind::ExtendedSleep { delay_ms } if *delay_ms >= 10_000 => {
                    if saw_staging {
                        saw_long_sleep = true;
                    }
                }
                BehaviorEventKind::LolbinSpawn { .. } => {
                    if saw_long_sleep {
                        saw_post_sleep_exec = true;
                    }
                }
                _ => {}
            }
        }

        if saw_staging && saw_long_sleep && saw_post_sleep_exec {
            Some("Sleep-skipping / delayed payload execution correlated across long window".into())
        } else if saw_staging && saw_long_sleep {
            Some("Extended sleep / NtDelayExecution after staging drop or RWX allocation".into())
        } else {
            None
        }
    }

    pub fn tracked_pid_count(&self) -> usize {
        self.per_pid.len()
    }
}

/// Generates a randomized, non-predictable local IPC/pipe identifier so malware cannot fingerprint static AV pipe names.
pub fn generate_stealth_pipe_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id() as u128;
    // Mix PID and monotonic/epoch entropy via splitmix64-style diffusion
    let mut z = (nanos as u64) ^ ((pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    format!(r"\\.\pipe\svc_telemetry_{z:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_long_window_sleep_evasion_correlation() {
        let mut tracker = StatefulBehaviorTracker::new();
        let pid = 7777;
        let t0 = 1_700_000_000;

        tracker.record_event(pid, t0, BehaviorEventKind::RwxAllocation { region_base: 0x1000_0000 });
        tracker.record_event(pid, t0 + 2, BehaviorEventKind::ExtendedSleep { delay_ms: 180_000 });
        // 30 minutes later, payload resumes and spawns LOLBin
        tracker.record_event(pid, t0 + 1800, BehaviorEventKind::LolbinSpawn { child_name: "powershell.exe".into() });

        let verdict = tracker.check_sleep_evasion_correlation(pid, t0 + 1805);
        assert!(verdict.is_some());
        assert!(verdict.unwrap().contains("Sleep-skipping"));
    }

    #[test]
    fn test_stealth_pipe_name_is_non_static() {
        let p1 = generate_stealth_pipe_name();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let p2 = generate_stealth_pipe_name();
        assert!(!p1.to_lowercase().contains("sentinel"));
        assert_ne!(p1, p2);
    }
}
