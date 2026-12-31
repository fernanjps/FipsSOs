#![forbid(unsafe_code)]

/// Reads current mixer volume (`0..=100`) and mute (`0|1`) into `[u8; 4]` if `arg != 0`.
pub const FIPSOS_IOCTL_AUDIO_GET_VOL: u64 = 0xC010_5013;
/// Sets deterministic PCM mixer volume (`0..=100`).
pub const FIPSOS_IOCTL_AUDIO_SET_VOL: u64 = 0xC010_5014;
/// Sets deterministic PCM mixer mute (`0|1`).
pub const FIPSOS_IOCTL_AUDIO_SET_MUTE: u64 = 0xC010_5015;

pub fn master_request(request: u64) -> bool {
    matches!(request, FIPSOS_IOCTL_AUDIO_GET_VOL | FIPSOS_IOCTL_AUDIO_SET_VOL | FIPSOS_IOCTL_AUDIO_SET_MUTE)
}

pub fn master_access(container_id: u32, user_namespace: bool) -> Result<(), i64> {
    if container_id == 0 && !user_namespace { Ok(()) } else { Err(-13) }
}

/// Check the full register before narrowing. Never probe the user's GET
/// pointer, report a range error or load the master state before authorization.
pub fn validate_master(request: u64, arg: u64, cid: u32, user_namespace: bool) -> Result<(), i64> {
    master_access(cid, user_namespace)?;
    match request {
        FIPSOS_IOCTL_AUDIO_GET_VOL => Ok(()),
        FIPSOS_IOCTL_AUDIO_SET_VOL if arg <= 100 => Ok(()),
        FIPSOS_IOCTL_AUDIO_SET_MUTE if arg <= 1 => Ok(()),
        _ => Err(-22),
    }
}
