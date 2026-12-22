#![forbid(unsafe_code)]
//! Exact rolling window over the last threshold denied packets per IPv4 source.
//! Timestamps are sampled under the caller's lock. Wrapping elapsed time also
//! works across the tick counter rollover. A ban never refreshes on new traffic.

pub const SOURCES: usize = 32;
const MAX_THRESHOLD: usize = 32;
const MAX_TICKS: u64 = 360_000;

#[derive(Clone, Copy)]
struct Source {
    ip: [u8; 4],
    times: [u64; MAX_THRESHOLD],
    next: usize,
    count: usize,
    last: u64,
    banned: bool,
}

impl Source {
    const EMPTY: Self = Self {
        ip: [0; 4], times: [0; MAX_THRESHOLD], next: 0, count: 0, last: 0, banned: false,
    };

    fn active(&self, now: u64, duration: u64) -> bool {
        self.banned && now.wrapping_sub(self.last) < duration
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Decision {
    Pass,
    Deny,
    Ban,
    RateDrop,
}

pub struct Limiter {
    sources: [Source; SOURCES],
    pub threshold: usize,
    pub window: u64,
    pub duration: u64,
    pub auto_bans: u64,
    pub rate_drops: u64,
}

impl Limiter {
    pub const fn new() -> Self {
        Self {
            sources: [Source::EMPTY; SOURCES], threshold: 8, window: 200, duration: 500,
            auto_bans: 0, rate_drops: 0,
        }
    }

    pub fn configure(&mut self, threshold: usize, window: u64, duration: u64) -> Result<(), i64> {
        if !(1..=MAX_THRESHOLD).contains(&threshold)
            || !(1..=MAX_TICKS).contains(&window) || !(1..=MAX_TICKS).contains(&duration)
        {
            return Err(-22);
        }
        self.threshold = threshold;
        self.window = window;
        self.duration = duration;
        self.clear();
        Ok(())
    }

    pub fn clear(&mut self) {
        for src in &mut self.sources {
            src.count = 0;
            src.banned = false;
        }
    }

    pub fn is_banned(&self, ip: [u8; 4], now: u64) -> bool {
        self.sources.iter().any(|s| s.ip == ip && s.active(now, self.duration))
    }

    pub fn active_bans(&self, now: u64) -> usize {
        self.sources.iter().filter(|s| s.active(now, self.duration)).count()
    }

    pub fn check(&mut self, ip: [u8; 4], now: u64, denied: bool) -> Decision {
        let normal = if denied { Decision::Deny } else { Decision::Pass };
        if ip[0] == 127 { return normal; }

        let existing = self.sources.iter().position(|s| s.count != 0 && s.ip == ip);
        if let Some(i) = existing {
            let s = &mut self.sources[i];
            if s.active(now, self.duration) {
                self.rate_drops = self.rate_drops.saturating_add(1);
                return Decision::RateDrop;
            }
            if s.banned {
                *s = Source::EMPTY;
            }
        }
        if !denied { return Decision::Pass; }

        // Never displace a live ban. Reuse expired bans/windows before
        // evicting a partially filled window. Equal ages pick the lowest slot.
        let index = existing.or_else(|| self.sources.iter().position(|s| s.count == 0))
            .or_else(|| self.sources.iter().enumerate().rev()
                .filter(|(_, s)| !s.active(now, self.duration))
                .max_by_key(|(_, s)| {
                    let age = now.wrapping_sub(s.last);
                    (s.banned || age >= self.window, age)
                })
                .map(|(i, _)| i));
        let Some(index) = index else { return Decision::Deny };
        let s = &mut self.sources[index];
        if s.count == 0 || s.ip != ip {
            *s = Source { ip, ..Source::EMPTY };
        }
        s.last = now;
        if s.count == self.threshold && now.wrapping_sub(s.times[s.next]) < self.window {
            s.banned = true;
            self.auto_bans = self.auto_bans.saturating_add(1);
            return Decision::Ban;
        }
        s.times[s.next] = now;
        s.next = (s.next + 1) % self.threshold;
        s.count = (s.count + 1).min(self.threshold);
        Decision::Deny
    }
}
