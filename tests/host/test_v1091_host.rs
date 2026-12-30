#![forbid(unsafe_code)]

//! Host regression tests for FipSOs v10.9.1 stability patch:
//!   1. `HandleTable` saturation to `MAX_HANDLES_PER_PROCESS` & `MAX_VFS_HANDLES` via user-facing
//!      `try_insert` returning `-EMFILE` (`-24`) without `panic!` and with zero leaked objects on close.
//!   2. `Termios` / `LineDiscipline` (`pty_ldisc.rs`) 44-byte `TCGETS2`/`TCSETS2` roundtrip and
//!      raw-mode (`!ICANON & !ECHO`) immediate delivery of `/bin/fips_f\t` without echoing `\t`.

extern crate alloc;
extern crate self as bitflags;
extern crate self as ostd;

use alloc::sync::Arc;
use alloc::vec::Vec;

mod test_cap_host_support;
pub use test_cap_host_support::{parser, process, service, sync, thread, vmo};

#[allow(dead_code)]
#[path = "../../kernel_objects/src/object.rs"]
mod object;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/handle.rs"]
mod handle;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/channel.rs"]
mod channel;
#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/pty_ldisc.rs"]
mod pty_ldisc;

use channel::{Channel, ChannelError, MessagePacket};
use handle::{
    HandleError, HandleId, HandleTable, Rights, MAX_HANDLES_PER_PROCESS, MAX_VFS_HANDLES,
};
use object::{KernelObject, Koid, ObjectType};
use pty_ldisc::{LineDiscipline, Termios, ECHO, ICANON, ISIG, VMIN, VTIME};

#[derive(Debug)]
struct DummyCapObj {
    koid: Koid,
}

impl DummyCapObj {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            koid: Koid::allocate(),
        })
    }
}

impl KernelObject for DummyCapObj {
    fn koid(&self) -> Koid {
        self.koid
    }
    fn object_type(&self) -> ObjectType {
        ObjectType::Vmo
    }
}

fn user_try_insert(tbl: &mut HandleTable, obj: Arc<dyn KernelObject>, rights: Rights) -> Result<HandleId, i64> {
    tbl.try_insert(obj, rights).map_err(|err| match err {
        HandleError::TableFull => -24, // -EMFILE
        HandleError::NotFound(_) => -9,
        HandleError::AccessDenied { .. } => -13,
        HandleError::WrongObjectType { .. } => -22,
    })
}

#[test]
fn handle_table_saturation_returns_emfile_and_recovers_zero_leaks() {
    assert!(MAX_HANDLES_PER_PROCESS >= 4096);
    assert!(MAX_VFS_HANDLES >= MAX_HANDLES_PER_PROCESS);

    let mut tbl = HandleTable::new();
    let mut held: Vec<(HandleId, Arc<DummyCapObj>)> = Vec::with_capacity(MAX_HANDLES_PER_PROCESS);

    for _ in 0..MAX_HANDLES_PER_PROCESS {
        let obj = DummyCapObj::new();
        let hid = user_try_insert(&mut tbl, Arc::clone(&obj) as Arc<dyn KernelObject>, Rights::ALL)
            .expect("insert within MAX_HANDLES_PER_PROCESS");
        assert_ne!(hid, HandleId::null());
        assert_eq!(Arc::strong_count(&obj), 2);
        held.push((hid, obj));
    }
    assert_eq!(tbl.len(), MAX_HANDLES_PER_PROCESS);

    // Overflowing via user path MUST return -EMFILE (-24), never panic, and never leak the rejected object.
    let rejected = DummyCapObj::new();
    assert_eq!(
        user_try_insert(&mut tbl, Arc::clone(&rejected) as Arc<dyn KernelObject>, Rights::ALL),
        Err(-24)
    );
    assert_eq!(Arc::strong_count(&rejected), 1);
    assert_eq!(tbl.len(), MAX_HANDLES_PER_PROCESS);

    // Channel transfer into a full HandleTable returns TooManyHandles cleanly without losing the packet.
    let (tx, rx) = Channel::create_pair();
    let (cap, _peer) = Channel::create_pair();
    let mut sender = HandleTable::new();
    let sh = user_try_insert(&mut sender, cap, Rights::ALL).unwrap();
    tx.send_transferred(&mut sender, alloc::vec![0xAB], &[(sh, None)]).unwrap();
    assert!(matches!(
        rx.recv_transferred(&mut tbl),
        Err(ChannelError::TooManyHandles(1))
    ));

    // Close all handles and verify full recovery + 0 leaked references.
    for (hid, obj) in held {
        assert!(tbl.remove(hid).is_ok());
        assert_eq!(Arc::strong_count(&obj), 1);
    }
    assert!(tbl.is_empty());

    // Previously blocked channel transfer now succeeds into the recovered table.
    let (_data, _legacy, installed) = rx.recv_transferred(&mut tbl).unwrap().unwrap();
    assert_eq!(installed.len(), 1);
    assert!(tbl.remove(installed[0]).is_ok());
    assert!(tbl.is_empty());

    // Verify bounded system-wide VFS table limit also returns -EMFILE without panicking and recovers cleanly.
    let mut vfs_tbl = HandleTable::with_max_handles(MAX_VFS_HANDLES);
    let shared = DummyCapObj::new();
    let mut ids = Vec::with_capacity(MAX_VFS_HANDLES);
    for _ in 0..MAX_VFS_HANDLES {
        ids.push(
            user_try_insert(&mut vfs_tbl, Arc::clone(&shared) as Arc<dyn KernelObject>, Rights::READ)
                .unwrap(),
        );
    }
    assert_eq!(
        user_try_insert(&mut vfs_tbl, Arc::clone(&shared) as Arc<dyn KernelObject>, Rights::READ),
        Err(-24)
    );
    for hid in ids {
        assert!(vfs_tbl.remove(hid).is_ok());
    }
    assert!(vfs_tbl.is_empty());
    assert_eq!(Arc::strong_count(&shared), 1);
    let _ = MessagePacket::new(Vec::new(), Vec::new());
}

#[test]
fn pty_termios2_raw_mode_delivers_tab_without_echo() {
    let mut ldisc = LineDiscipline::new();
    let orig = ldisc.termios;
    assert!(orig.is_canonical() && orig.is_echo() && orig.is_isig());

    // Roundtrip 44-byte Linux struct termios2 (TCGETS2 / TCSETS2 used by glibc tcgetattr/tcsetattr).
    let raw44 = orig.to_bytes2();
    let mut decoded = Termios::from_bytes2(&raw44);
    assert!(decoded == orig);
    assert_eq!(decoded.c_ispeed, 38400);
    assert_eq!(decoded.c_ospeed, 38400);

    // Disable ICANON | ECHO | ISIG (exact mode requested by sh_readline.c).
    decoded.c_lflag &= !(ICANON | ECHO | ISIG);
    decoded.c_cc[VMIN] = 1;
    decoded.c_cc[VTIME] = 0;
    let raw_mode = Termios::from_bytes2(&decoded.to_bytes2());
    ldisc.on_termios_update(raw_mode, false);
    assert!(!ldisc.termios.is_canonical() && !ldisc.termios.is_echo() && !ldisc.termios.is_isig());

    // Feeding `/bin/fips_f\t` delivers bytes immediately to slave without echoing `\t` back to master.
    let input = b"/bin/fips_f\t";
    let (consumed, sig) = ldisc.feed_from_master(input);
    assert_eq!(consumed, input.len());
    assert_eq!(sig, None);
    assert!(ldisc.out_queue.is_empty(), "raw mode must not echo Tab back to PTY master");
    assert!(ldisc.slave_has_readable());

    let mut got = [0u8; 32];
    let n = ldisc.in_queue.pop_into(&mut got, false);
    assert_eq!(&got[..n], input);

    // Arrows also arrive immediately raw without canonical buffering or echo.
    let arrows = b"\x1b[A\x1b[B";
    let (c2, sig2) = ldisc.feed_from_master(arrows);
    assert_eq!((c2, sig2), (arrows.len(), None));
    assert!(ldisc.out_queue.is_empty());
    let n2 = ldisc.in_queue.pop_into(&mut got, false);
    assert_eq!(&got[..n2], arrows);

    // Restoring saved termios re-enables canonical + echo + ISIG cleanly.
    ldisc.on_termios_update(orig, false);
    assert!(ldisc.termios.is_canonical() && ldisc.termios.is_echo() && ldisc.termios.is_isig());
}
