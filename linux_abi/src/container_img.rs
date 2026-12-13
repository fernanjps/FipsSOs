#![forbid(unsafe_code)]

//! Kernel OCI-Style Container Image Registry & Zero-Copy Rootfs Cloning (`linux_abi::container_img`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::sync::SpinLock;

use crate::syscall::GLOBAL_VFS;
use crate::vfs::normalize_path;

pub const CTR_OP_IMAGE_REGISTER: u32 = 7;
pub const CTR_OP_IMAGE_LIST: u32 = 8;
pub const CTR_OP_CLONE_ROOTFS: u32 = 9;

pub const MAX_IMAGES: usize = 16;
pub const CTR_IMAGE_INFO_BYTES: usize = 320;

#[derive(Clone)]
pub struct ImageRecord {
    pub active: bool,
    pub id: u32,
    pub default_mem_mb: u32,
    pub repo_tag: String,
    pub root_path: String,
    pub mode: String,
    pub default_hostname: String,
    pub default_cmd: String,
    pub default_env: String,
}

impl ImageRecord {
    const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            default_mem_mb: 0,
            repo_tag: String::new(),
            root_path: String::new(),
            mode: String::new(),
            default_hostname: String::new(),
            default_cmd: String::new(),
            default_env: String::new(),
        }
    }
}

struct ImageRegistry {
    next_id: u32,
    slots: [ImageRecord; MAX_IMAGES],
}

impl ImageRegistry {
    const fn new() -> Self {
        Self {
            next_id: 1,
            slots: [const { ImageRecord::empty() }; MAX_IMAGES],
        }
    }
}

static IMAGES: SpinLock<ImageRegistry> = SpinLock::new(ImageRegistry::new());

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from(core::str::from_utf8(&buf[..end]).unwrap_or("").trim())
}

fn write_fixed(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

fn encode_image(img: &ImageRecord) -> [u8; CTR_IMAGE_INFO_BYTES] {
    let mut out = [0u8; CTR_IMAGE_INFO_BYTES];
    out[0..4].copy_from_slice(&img.id.to_le_bytes());
    out[4..8].copy_from_slice(&img.default_mem_mb.to_le_bytes());
    write_fixed(&mut out[8..56], &img.repo_tag);
    write_fixed(&mut out[56..120], &img.root_path);
    write_fixed(&mut out[120..144], &img.mode);
    write_fixed(&mut out[144..176], &img.default_hostname);
    write_fixed(&mut out[176..240], &img.default_cmd);
    write_fixed(&mut out[240..320], &img.default_env);
    out
}

fn upsert_image(mut rec: ImageRecord) -> i64 {
    let mut reg = IMAGES.lock();
    if let Some(slot) = reg
        .slots
        .iter_mut()
        .find(|s| s.active && s.repo_tag == rec.repo_tag)
    {
        rec.id = slot.id;
        rec.active = true;
        *slot = rec;
        return slot.id as i64;
    }
    let Some(pos) = reg.slots.iter().position(|s| !s.active) else {
        return -12; // -ENOMEM
    };
    let id = reg.next_id;
    reg.next_id = id.saturating_add(1);
    rec.active = true;
    rec.id = id;
    reg.slots[pos] = rec;
    id as i64
}

/// Seeds built-in Zero-Copy VMO images (`fipsos/base:6.4` and `fipsos/ai-runtime:6.4`).
pub fn seed_default_images() {
    let _ = upsert_image(ImageRecord {
        active: true,
        id: 0,
        default_mem_mb: 0,
        repo_tag: String::from("fipsos/base:6.4"),
        root_path: String::from("/containers/base-rootfs"),
        mode: String::from("ZeroCopy-VMO"),
        default_hostname: String::new(),
        default_cmd: String::new(),
        default_env: String::new(),
    });
    let _ = upsert_image(ImageRecord {
        active: true,
        id: 0,
        default_mem_mb: 0,
        repo_tag: String::from("fipsos/ai-runtime:6.4"),
        root_path: String::from("/containers/ai-rootfs"),
        mode: String::from("ZeroCopy-VMO"),
        default_hostname: String::new(),
        default_cmd: String::new(),
        default_env: String::new(),
    });
}

pub(crate) fn is_web_image(tag: &str) -> bool {
    let root = IMAGES.lock().slots.iter()
        .find(|image| image.active && image.repo_tag == tag)
        .map(|image| image.root_path.clone());
    root.is_some_and(|root| {
        is_allowed_container_root(&root) && crate::vfs::links::reject_symlink_ancestors(&root).is_ok()
    })
}

fn is_allowed_container_root(p: &str) -> bool {
    (p.starts_with("/containers/") && p.len() > "/containers/".len())
        || (p.starts_with("/mnt/ext2/containers/") && p.len() > "/mnt/ext2/containers/".len())
}

fn valid_image_tag(tag: &str) -> bool {
    !tag.is_empty() && !tag.contains("..") && !tag.chars().any(|c| c.is_control() || c == '\\')
}

fn clone_vfs_rootfs_zerocopy(src_raw: &str, dst_raw: &str) -> i64 {
    let src_root = normalize_path(src_raw);
    let dst_root = normalize_path(dst_raw);
    if !is_allowed_container_root(&src_root) || !is_allowed_container_root(&dst_root) {
        return -22; // -EINVAL
    }
    if let Err(e) = crate::vfs::links::reject_symlink_ancestors(&src_root) {
        return e;
    }
    if let Err(e) = crate::vfs::links::reject_symlink_ancestors(&dst_root) {
        return e;
    }
    let mut vfs = GLOBAL_VFS.lock();
    if !vfs.is_directory(&src_root) {
        return -2; // -ENOENT
    }
    let src_prefix = format!("{}/", src_root);
    let subdirs: Vec<String> = vfs
        .directories
        .iter()
        .filter(|d| d.as_str() == src_root || d.starts_with(&src_prefix))
        .cloned()
        .collect();
    let files: Vec<(String, _)> = vfs
        .registered_files
        .iter()
        .filter(|(p, _)| p.starts_with(&src_prefix))
        .map(|(p, m)| (p.clone(), m.clone()))
        .collect();

    vfs.add_directory(&dst_root);
    for d in subdirs {
        let rel = d.strip_prefix(&src_root).unwrap_or("");
        vfs.add_directory(&format!("{}{}", dst_root, rel));
    }
    for (p, meta) in files {
        let rel = p.strip_prefix(&src_root).unwrap_or("");
        let target = format!("{}{}", dst_root, rel);
        let handle = if !meta.is_device
            && (rel.starts_with("/bin/")
                || rel.starts_with("/lib/")
                || rel.starts_with("/usr/")
                || rel.starts_with("/models/"))
        {
            let Some(readonly) = vfs.duplicate_handle_readonly(meta.handle) else {
                return -13;
            };
            readonly
        } else {
            meta.handle
        };
        vfs.register_file(target, handle, meta.file_size, meta.is_device);
    }
    0
}

/// Dispatches container image operations (`7..=9`) for `FIPSOS_IOCTL_CONTAINER_CTL`.
pub fn dispatch_image_op(op: u32, data_ptr: u64, src_hint: &str, dst_root: &str) -> i64 {
    match op {
        CTR_OP_IMAGE_REGISTER => {
            if data_ptr == 0 {
                return -14;
            }
            let mut raw = [0u8; CTR_IMAGE_INFO_BYTES];
            if read_user_bytes(data_ptr, &mut raw).is_err() {
                return -14;
            }
            let mem_mb = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let repo_tag = read_cstr(&raw[8..56]);
            let root_path = normalize_path(&read_cstr(&raw[56..120]));
            if !valid_image_tag(&repo_tag) || !is_allowed_container_root(&root_path) {
                return -22;
            }
            if let Err(e) = crate::vfs::links::reject_symlink_ancestors(&root_path) {
                return e;
            }
            if !GLOBAL_VFS.lock().is_directory(&root_path) {
                return -2;
            }
            let mode = read_cstr(&raw[120..144]);
            let id = upsert_image(ImageRecord {
                active: true,
                id: 0,
                default_mem_mb: mem_mb,
                repo_tag: repo_tag.clone(),
                root_path: root_path.clone(),
                mode: if mode.is_empty() { String::from("RootFS") } else { mode },
                default_hostname: read_cstr(&raw[144..176]),
                default_cmd: read_cstr(&raw[176..240]),
                default_env: read_cstr(&raw[240..320]),
            });
            if id > 0 {
                ostd::early_println!(
                    "[container::img] Imagen #{} \"{}\" -> root=\"{}\"",
                    id,
                    repo_tag,
                    root_path
                );
            }
            id
        }
        CTR_OP_IMAGE_LIST => {
            if data_ptr == 0 {
                return -14;
            }
            let items: Vec<[u8; CTR_IMAGE_INFO_BYTES]> = {
                let reg = IMAGES.lock();
                reg.slots.iter().filter(|i| i.active).map(encode_image).collect()
            };
            for (i, raw) in items.iter().enumerate() {
                let Some(ptr) = data_ptr.checked_add((i * CTR_IMAGE_INFO_BYTES) as u64) else {
                    return -14;
                };
                if write_user_bytes(ptr, raw).is_err() {
                    return -14;
                }
            }
            items.len() as i64
        }
        CTR_OP_CLONE_ROOTFS => clone_vfs_rootfs_zerocopy(src_hint, dst_root),
        _ => -22,
    }
}
