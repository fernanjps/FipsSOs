//! x86_64 Hardware Entropy (`RDSEED` / `RDRAND`) and RFC 8439 ChaCha20 CSPRNG.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use crate::sync::SpinLock;

static HAS_RDRAND: AtomicBool = AtomicBool::new(false);
static HAS_RDSEED: AtomicBool = AtomicBool::new(false);
static ACTIVE_SOURCE: AtomicU8 = AtomicU8::new(3); // 0=FALLBACK, 1=RDSEED, 2=RDRAND
static CSPRNG: SpinLock<ChaCha20State> = SpinLock::new(ChaCha20State::unseeded());

fn hw_rdseed_u64() -> Option<u64> {
    if !HAS_RDSEED.load(Ordering::Relaxed) {
        return None;
    }
    for _ in 0..16 {
        let mut val: u64 = 0;
        let mut ok: u8 = 0;
        // SAFETY: CPUID.07h.0:EBX[18] verified `RDSEED` availability during `entropy::init()`.
        unsafe {
            core::arch::asm!(
                "rdseed {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

fn hw_rdrand_u64() -> Option<u64> {
    if !HAS_RDRAND.load(Ordering::Relaxed) {
        return None;
    }
    for _ in 0..16 {
        let mut val: u64 = 0;
        let mut ok: u8 = 0;
        // SAFETY: CPUID.01h:ECX[30] verified `RDRAND` availability during `entropy::init()`.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

struct ChaCha20State {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    bytes_since_reseed: usize,
    seeded: bool,
}

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let initial: [u32; 16] = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        key[0], key[1], key[2], key[3],
        key[4], key[5], key[6], key[7],
        counter, nonce[0], nonce[1], nonce[2],
    ];
    let mut x = initial;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = x[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

impl ChaCha20State {
    const fn unseeded() -> Self {
        Self {
            key: [0; 8],
            nonce: [0; 3],
            counter: 1,
            bytes_since_reseed: 0,
            seeded: false,
        }
    }

    /// Seeds ChaCha20 from `RDSEED`/`RDRAND`, or uses documented boot-time TSC+HPET+RTC fallback
    /// ONLY when the hypervisor/CPU lacks hardware RNG so `getrandom` never hangs in `-EAGAIN`.
    fn reseed_fallback(&mut self) -> bool {
        let dt = super::rtc_power::read_rtc();
        let hpet0 = super::ioapic::hpet_counter();
        let ticks = super::idt::timer_ticks();
        let cpu = super::current_cpu_index() as u64;
        let rtc_packed = ((dt.year as u64) << 40)
            ^ ((dt.month as u64) << 32)
            ^ ((dt.day as u64) << 24)
            ^ ((dt.hour as u64) << 16)
            ^ ((dt.minute as u64) << 8)
            ^ (dt.second as u64);

        let mut mix = [
            0x6A09_E667u32, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
            0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
            (rtc_packed ^ hpet0) as u32,
            ((rtc_packed ^ hpet0) >> 32) as u32,
            (ticks ^ cpu ^ 0x9E37_79B9_7F4A_7C15) as u32,
        ];
        // Measure successive execution intervals. Wall time alone is predictable,
        // so reject a stuck timer and bound both initialization and reseeding.
        let mut accepted = 0;
        let mut last = crate::time::read_tsc();
        let mut previous_delta = 0;
        let mut previous_diff = 0;
        for _ in 0..8192 {
            core::hint::spin_loop();
            let hpet = super::ioapic::hpet_counter();
            let now = crate::time::read_tsc();
            let delta = now.wrapping_sub(last);
            let diff = delta.wrapping_sub(previous_delta);
            let stuck = delta == 0 || diff == 0 || diff == previous_diff;
            (last, previous_delta, previous_diff) = (now, delta, diff);
            if stuck { continue; }
            let i = accepted % mix.len();
            let sample = delta ^ hpet.rotate_left(17);
            mix[i] = mix[i].rotate_left(7) ^ sample as u32 ^ (sample >> 32) as u32;
            accepted += 1;
            if accepted == 512 { break; }
        }
        if accepted < 512 { return false; }
        for i in 0..8 {
            self.key[i] ^= mix[i];
        }
        for i in 0..3 {
            self.nonce[i] ^= mix[8 + i];
        }
        let whitened = chacha20_block(&self.key, 0, &self.nonce);
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes(whitened[i * 4..i * 4 + 4].try_into().unwrap());
        }
        self.counter = 1;
        self.bytes_since_reseed = 0;
        self.seeded = true;
        ACTIVE_SOURCE.store(0, Ordering::Release);
        true
    }

    fn reseed(&mut self) -> bool {
        let mut raw_words = [0u32; 12];
        let mut used_rdseed = false;
        let mut used_rdrand = false;
        for i in 0..6 {
            let s = if let Some(v) = hw_rdseed_u64() {
                used_rdseed = true;
                v
            } else if let Some(v) = hw_rdrand_u64() {
                used_rdrand = true;
                v
            } else {
                return self.reseed_fallback();
            };
            raw_words[i * 2] = s as u32;
            raw_words[i * 2 + 1] = (s >> 32) as u32;
        }
        ACTIVE_SOURCE.store(if used_rdseed && !used_rdrand { 1 } else if used_rdseed { 1 } else { 2 }, Ordering::Release);
        for i in 0..8 {
            self.key[i] ^= raw_words[i];
        }
        for i in 0..3 {
            self.nonce[i] ^= raw_words[8 + i];
        }
        // Fast-key-erasure whitening pass over block 0.
        let whitened = chacha20_block(&self.key, 0, &self.nonce);
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes(whitened[i * 4..i * 4 + 4].try_into().unwrap());
        }
        self.counter = 1;
        self.bytes_since_reseed = 0;
        self.seeded = true;
        true
    }

    fn rekey_if_needed(&mut self) {
        if self.bytes_since_reseed >= 65536 && !self.reseed() {
            let next = chacha20_block(&self.key, self.counter, &self.nonce);
            for (word, bytes) in self.key.iter_mut().zip(next.chunks_exact(4)) {
                *word = u32::from_le_bytes(bytes.try_into().unwrap());
            }
            self.counter = 1;
            self.bytes_since_reseed = 0;
        }
    }

    fn fill(&mut self, dst: &mut [u8]) -> Result<(), ()> {
        if !self.seeded && !self.reseed() {
            return Err(());
        }
        let mut off = 0usize;
        while off < dst.len() {
            self.rekey_if_needed();
            let block = chacha20_block(&self.key, self.counter, &self.nonce);
            self.counter = self.counter.wrapping_add(1);
            let n = (dst.len() - off).min(64).min(65536 - self.bytes_since_reseed);
            dst[off..off + n].copy_from_slice(&block[..n]);
            off += n;
            self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(n);
        }
        Ok(())
    }
}

/// Probes `RDSEED` / `RDRAND` via CPUID and seeds the kernel ChaCha20 CSPRNG.
pub fn init() {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let rdrand = if leaf0.eax >= 1 {
        let leaf1 = core::arch::x86_64::__cpuid(1);
        (leaf1.ecx & (1 << 30)) != 0
    } else {
        false
    };
    let rdseed = if leaf0.eax >= 7 {
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        (leaf7.ebx & (1 << 18)) != 0
    } else {
        false
    };
    HAS_RDRAND.store(rdrand, Ordering::Release);
    HAS_RDSEED.store(rdseed, Ordering::Release);
    let _ = CSPRNG.lock().reseed();
    crate::early_println!(
        "[ostd::arch::entropy] ChaCha20 CSPRNG active (HW={}, RDSEED={}, RDRAND={})",
        entropy_source_name(),
        rdseed,
        rdrand
    );
}

/// Fills the buffer from ChaCha20. Clock-only guests have no guaranteed hardware entropy.
pub fn fill_bytes(dst: &mut [u8]) -> Result<(), ()> {
    CSPRNG.lock().fill(dst)
}

/// Returns the active primary entropy source identifier.
pub fn entropy_source_name() -> &'static str {
    match ACTIVE_SOURCE.load(Ordering::Relaxed) {
        1 => "RDSEED",
        2 => "RDRAND",
        0 => "FALLBACK_TSC_HPET_RTC",
        _ => "UNSEEDED",
    }
}

/// Returns `true` when hardware entropy instructions (`RDSEED` or `RDRAND`) are supported.
pub fn hw_rng_available() -> bool {
    matches!(ACTIVE_SOURCE.load(Ordering::Relaxed), 1 | 2)
}
