#![forbid(unsafe_code)]

//! Web panel credentials shared by the control ioctl and authenticated HTTP requests.

use ostd::sync::SpinLock;

use super::GLOBAL_VFS;

const MAX_TOKEN_LEN: usize = 127;
const MIN_TOKEN_LEN: usize = 12;
const CANONICAL_TOKEN_PATH: &str = "/disk/web_token";
const EXT2_TOKEN_PATH: &str = "/mnt/ext2/etc/fipsos/web_token";
const RAM_TOKEN_PATH: &str = "/etc/fipsos/web_token";

struct Token {
    len: usize,
    bytes: [u8; MAX_TOKEN_LEN],
}

impl Token {
    fn new(text: &[u8]) -> Option<Self> {
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&text.len())
            || text.iter().any(|&b| !(0x21..=0x7e).contains(&b))
        {
            return None;
        }
        let mut bytes = [0; MAX_TOKEN_LEN];
        bytes[..text.len()].copy_from_slice(text);
        Some(Self {
            len: text.len(),
            bytes,
        })
    }

    fn matches(&self, provided: &[u8]) -> bool {
        let mut diff = self.len ^ provided.len();
        for (i, &expected) in self.bytes.iter().enumerate() {
            let byte = provided.get(i).copied().unwrap_or(0);
            diff |= usize::from(expected ^ byte);
        }
        diff == 0
    }
}

// Cache the credential so VFS contention cannot change which token HTTP accepts.
static TOKEN: SpinLock<Option<Token>> = SpinLock::new(None);
// Consecutive failed HTTP authentication tracker: (failures, lockout_until_tick).
static AUTH_LIMITER: SpinLock<(u32, u64)> = SpinLock::new((0, 0));
const MAX_AUTH_FAILURES: u32 = 12;
const AUTH_LOCKOUT_TICKS: u64 = 200; // 2s base backoff at 100 Hz

fn parse_token_bytes(bytes: &[u8]) -> Option<Token> {
    if bytes.len() > MAX_TOKEN_LEN + 2 {
        return None;
    }
    let text = core::str::from_utf8(bytes).ok()?;
    Token::new(text.trim_end_matches(['\r', '\n']).as_bytes())
}

fn read_vfs_token(path: &str) -> Option<Token> {
    let vfs = GLOBAL_VFS.lock();
    if vfs.get_file_size_by_path(path)? > MAX_TOKEN_LEN + 2 {
        return None;
    }
    let bytes = vfs.read_all_by_path(path).ok()?;
    parse_token_bytes(&bytes)
}

fn read_ext2_token() -> Option<Token> {
    if !crate::ext2::is_mounted() {
        return None;
    }
    let st = crate::ext2::stat_path(EXT2_TOKEN_PATH).ok()?;
    if st.size as usize > MAX_TOKEN_LEN + 2 {
        return None;
    }
    let bytes = crate::ext2::read_file_all(EXT2_TOKEN_PATH).ok()?;
    parse_token_bytes(&bytes)
}

fn persist_ext2_token(payload: &[u8]) -> Result<(), i64> {
    for dir in ["/mnt/ext2/etc", "/mnt/ext2/etc/fipsos"] {
        match crate::ext2::mkdir(dir, 0o755) {
            Ok(()) | Err(-17) => {}
            Err(e) => return Err(e),
        }
    }
    crate::ext2::write_file_with_mode(EXT2_TOKEN_PATH, 0, payload, true, true, 0o600)?;
    Ok(())
}

pub(in crate::syscall) fn prepare_token() -> Result<(), i64> {
    if TOKEN.lock().is_some() {
        return Ok(());
    }
    // Unified canonical lookup order: DiskFS (/disk/web_token) -> ext2 -> RAM fallback.
    let configured = read_vfs_token(CANONICAL_TOKEN_PATH)
        .or_else(read_ext2_token)
        .or_else(|| read_vfs_token(RAM_TOKEN_PATH));
    let mut guard = TOKEN.lock();
    if guard.is_none() {
        *guard = Some(match configured {
            Some(token) => token,
            None => {
                let mut random = [0; 24];
                ostd::arch::x86_64::entropy::fill_bytes(&mut random).map_err(|_| -11i64)?;
                let hex = b"0123456789abcdef";
                let mut bytes = [0; MAX_TOKEN_LEN];
                for (pair, byte) in bytes.chunks_exact_mut(2).zip(random) {
                    pair.copy_from_slice(&[
                        hex[usize::from(byte >> 4)],
                        hex[usize::from(byte & 15)],
                    ]);
                }
                Token {
                    len: random.len() * 2,
                    bytes,
                }
            }
        });
    }
    Ok(())
}

/// Installs a token that is already stored in the boot configuration.
pub(in crate::syscall) fn restore_token(text: &str) -> Result<(), i64> {
    let token = Token::new(text.as_bytes()).ok_or(-22i64)?;
    *TOKEN.lock() = Some(token);
    *AUTH_LIMITER.lock() = (0, 0);
    Ok(())
}

pub(in crate::syscall) fn set_runtime_token(text: &str) -> Result<(), i64> {
    let token = Token::new(text.as_bytes()).ok_or(-22i64)?;
    let mut line = [0u8; MAX_TOKEN_LEN + 1];
    line[..text.len()].copy_from_slice(text.as_bytes());
    line[text.len()] = b'\n';
    let payload = &line[..=text.len()];

    // Persist to backing storage outside GLOBAL_VFS and propagate any write failure (L12-31).
    let diskfs_writable = !crate::diskfs::is_protected_mode() && ostd::storage::is_storage_ready();
    if diskfs_writable {
        crate::diskfs::save_file(CANONICAL_TOKEN_PATH, payload).map_err(|_| -5i64)?;
    }
    if crate::ext2::is_mounted() && (!crate::ext2::is_read_only() || !diskfs_writable) {
        persist_ext2_token(payload)?;
    }

    {
        let mut vfs = GLOBAL_VFS.lock();
        vfs.create_or_update_disk_file(CANONICAL_TOKEN_PATH, payload)?;
        if vfs.get_file_size_by_path(RAM_TOKEN_PATH).is_some() {
            vfs.create_or_update_disk_file(RAM_TOKEN_PATH, payload)?;
        }
    }
    *TOKEN.lock() = Some(token);
    *AUTH_LIMITER.lock() = (0, 0);
    Ok(())
}

pub(in crate::syscall) fn copy_token(out: &mut [u8]) {
    out.fill(0);
    if let Some(token) = TOKEN.lock().as_ref() {
        let len = token.len.min(out.len().saturating_sub(1));
        out[..len].copy_from_slice(&token.bytes[..len]);
    }
}

pub(in crate::syscall) fn is_authorized(headers: &str) -> bool {
    let now = ostd::arch::x86_64::idt::timer_ticks();
    {
        let mut limiter = AUTH_LIMITER.lock();
        if limiter.0 >= MAX_AUTH_FAILURES {
            if now < limiter.1 {
                return false;
            }
            // Start a fresh window. One stale credential must not immediately
            // renew the lockout for every session after it expires.
            *limiter = (0, 0);
        }
    }
    let matched = {
        let guard = TOKEN.lock();
        let Some(token) = guard.as_ref() else {
            return false;
        };
        let mut custom = false;
        let mut authorization = false;
        let mut bad = false;
        for line in headers.split("\r\n").skip(1) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim_matches([' ', '\t']);
            if name.eq_ignore_ascii_case("x-fipsos-token") {
                if custom || !token.matches(value.as_bytes()) {
                    bad = true;
                    break;
                }
                custom = true;
            } else if name.eq_ignore_ascii_case("authorization") {
                let Some((scheme, credentials)) = value.split_once(' ') else {
                    bad = true;
                    break;
                };
                if authorization
                    || !scheme.eq_ignore_ascii_case("bearer")
                    || !token.matches(credentials.trim_start_matches(' ').as_bytes())
                {
                    bad = true;
                    break;
                }
                authorization = true;
            }
        }
        !bad && (custom || authorization)
    };
    let mut limiter = AUTH_LIMITER.lock();
    if matched {
        *limiter = (0, 0);
    } else {
        let fails = limiter.0.saturating_add(1);
        let until = if fails >= MAX_AUTH_FAILURES {
            let shift = (fails - MAX_AUTH_FAILURES).min(4);
            now.saturating_add(AUTH_LOCKOUT_TICKS.saturating_mul(1u64 << shift))
        } else {
            limiter.1
        };
        *limiter = (fails, until);
    }
    matched
}
