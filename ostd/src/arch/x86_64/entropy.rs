//! x86_64 Hardware Entropy (`RDSEED` / `RDRAND`) and RFC 8439 ChaCha20 CSPRNG.

use core::sync::atomic::{AtomicBool, Ordering};
use crate::sync::SpinLock;

static HAS_RDRAND: AtomicBool = AtomicBool::new(false);
static HAS_RDSEED: AtomicBool = AtomicBool::new(false);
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

    fn reseed(&mut self) -> bool {
        let mut raw_words = [0u32; 12];
        for i in 0..6 {
            let Some(s) = hw_rdseed_u64().or_else(hw_rdrand_u64) else { return false };
            raw_words[i * 2] = s as u32;
            raw_words[i * 2 + 1] = (s >> 32) as u32;
        }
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

    fn fill(&mut self, dst: &mut [u8]) -> Result<(), ()> {
        if !self.seeded && !self.reseed() {
            return Err(());
        }
        if self.bytes_since_reseed >= 65536 && !self.reseed() {
            // A previously seeded generator remains usable. Rekey without
            // depending on the availability of a fresh hardware sample.
            let next = chacha20_block(&self.key, self.counter, &self.nonce);
            for (word, bytes) in self.key.iter_mut().zip(next.chunks_exact(4)) {
                *word = u32::from_le_bytes(bytes.try_into().unwrap());
            }
            self.counter = 1;
            self.bytes_since_reseed = 0;
        }
        let mut off = 0usize;
        while off < dst.len() {
            let block = chacha20_block(&self.key, self.counter, &self.nonce);
            self.counter = self.counter.wrapping_add(1);
            let n = (dst.len() - off).min(64);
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

/// Fills `dst` with ChaCha20 cryptographically strong pseudo-random bytes reseeded by HW RNG.
pub fn fill_bytes(dst: &mut [u8]) -> Result<(), ()> {
    CSPRNG.lock().fill(dst)
}

/// Returns the active primary entropy source identifier.
pub fn entropy_source_name() -> &'static str {
    if HAS_RDSEED.load(Ordering::Relaxed) {
        "RDSEED"
    } else if HAS_RDRAND.load(Ordering::Relaxed) {
        "RDRAND"
    } else {
        "UNAVAILABLE"
    }
}

/// Returns `true` when hardware entropy instructions (`RDSEED` or `RDRAND`) are supported.
pub fn hw_rng_available() -> bool {
    HAS_RDSEED.load(Ordering::Relaxed) || HAS_RDRAND.load(Ordering::Relaxed)
}
