#![forbid(unsafe_code)]

//! Names are mount-local. Descriptions and mappings pin the same inode across
//! rename/unlink. FAT32_IO_LOCK serializes directory edits and inode snapshots.
//! Never wait for a disk while holding an IRQ spinlock, including on last drop.

use alloc::{collections::{BTreeMap, BTreeSet}, string::String, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use ostd::sync::SpinLock;
use super::{dir_mut, dir_walk, fat_table, lock_fat32_io, split_mount_path, volume_at, writable,
    Fat32Entry, Fat32Volume};

type Error = &'static str;
type Name = (usize, u64);

pub fn entry_ino(rel: &str, _first_cluster: u32) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    let mut first = true;
    for part in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if !first { h = (h ^ u64::from(b'/')).wrapping_mul(0x100_0000_01B3); }
        for byte in part.bytes() {
            h = (h ^ u64::from(byte.to_ascii_uppercase())).wrapping_mul(0x100_0000_01B3);
        }
        first = false;
    }
    if first { 2 } else { (h & i64::MAX as u64).max(3) }
}

struct Binding {
    ino: u64,
    file: Weak<OpenFile>,
}

static NAMES: SpinLock<BTreeMap<Name, Binding>> = SpinLock::new(BTreeMap::new());
// Only displaced identities need to be reserved. A series of renames
// through distinct temporary paths must not leave a tombstone per old name.
static DISPLACED: SpinLock<BTreeSet<Name>> = SpinLock::new(BTreeSet::new());
static EPOCH: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static NEXT: AtomicU64 = AtomicU64::new(3);
static PENDING: SpinLock<Vec<(usize, u64, u32)>> = SpinLock::new(Vec::new());

pub(crate) fn epoch(idx: usize) -> u64 {
    EPOCH[idx].load(Ordering::Acquire)
}

pub(super) fn unmount(idx: usize) {
    EPOCH[idx].fetch_add(1, Ordering::AcqRel);
    NAMES.lock().retain(|&(v, _), _| v != idx);
    DISPLACED.lock().retain(|&(v, _)| v != idx);
}

pub(crate) fn ino(idx: usize, rel: &str) -> u64 {
    let base = entry_ino(rel, 0);
    let mut names = NAMES.lock();
    if let Some(binding) = names.get(&(idx, base)) { return binding.ino; }
    let displaced = DISPLACED.lock();
    if !displaced.contains(&(idx, base)) { return base; }
    // The name was reused while its path-derived number was still pinned.
    loop {
        let ino = NEXT.fetch_add(1, Ordering::Relaxed) & i64::MAX as u64;
        if ino >= 3 && !displaced.contains(&(idx, ino)) && !names.values().any(|b| b.ino == ino) {
            names.insert((idx, base), Binding { ino, file: Weak::new() });
            return ino;
        }
    }
}

pub(crate) fn path_id(path: &str) -> Option<(u32, u64)> {
    let (idx, rel) = split_mount_path(path)?;
    let _io = lock_fat32_io();
    let (_, canonical, entry) = resolve(&volume_at(idx)?, rel).ok()?;
    entry?;
    Some((idx as u32 + 2, ino(idx, &canonical)))
}

#[derive(Clone)]
enum Location {
    Linked(u32, Fat32Entry),
    Unlinked(Fat32Entry),
}

pub struct OpenFile {
    pub idx: usize,
    pub ino: u64,
    pub epoch: u64,
    location: SpinLock<Location>,
    size: AtomicUsize,
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if let Location::Unlinked(entry) = &*self.location.lock() {
            let mut displaced = DISPLACED.lock();
            if self.epoch == epoch(self.idx) { displaced.remove(&(self.idx, self.ino)); }
            drop(displaced);
            if entry.first_cluster >= 2 {
                PENDING.lock().push((self.idx, self.epoch, entry.first_cluster));
            }
        }
    }
}

// Called with FAT32_IO_LOCK, on the next mutation or sync. A replug must
// never apply a queued release to a different medium in the same slot.
fn reap_locked() -> Result<(), Error> {
    while let Some((idx, generation, first)) = { let mut q = PENDING.lock(); q.pop() } {
        if generation == epoch(idx) {
            if let Some(vol) = volume_at(idx) {
                fat_table::free_chain(&writable(vol)?, first)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn reap() -> Result<(), Error> {
    let _io = lock_fat32_io();
    reap_locked()
}

fn resolve(vol: &Fat32Volume, rel: &str) -> Result<(u32, String, Option<Fat32Entry>), Error> {
    let mut path = String::new();
    let (dir, _, entry) = dir_walk::resolve_canonical(vol, rel, Some(&mut path))?;
    Ok((dir, path, entry))
}

pub(crate) fn open(path: &str) -> Result<Arc<OpenFile>, Error> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(path).ok_or("Ruta FAT32 invalida")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    let (parent, canonical, entry) = resolve(&vol, rel)?;
    let entry = entry.ok_or("Archivo no encontrado")?;
    if entry.is_dir { return Err("Es un directorio"); }
    let key = (idx, entry_ino(&canonical, 0));
    let ino = ino(idx, &canonical);
    let mut names = NAMES.lock();
    if names.len() >= 64 {
        names.retain(|&(_, base), b| b.ino != base || b.file.strong_count() != 0);
    }
    let binding = names.entry(key).or_insert_with(|| Binding { ino, file: Weak::new() });
    if let Some(file) = binding.file.upgrade() {
        file.size.store(entry.size as usize, Ordering::Release);
        return Ok(file);
    }
    let file = Arc::new(OpenFile {
        idx, ino: binding.ino, epoch: epoch(idx),
        size: AtomicUsize::new(entry.size as usize),
        location: SpinLock::new(Location::Linked(parent, entry)),
    });
    binding.file = Arc::downgrade(&file);
    Ok(file)
}

impl OpenFile {
    pub fn cache_id(&self) -> (u32, u64) { (self.idx as u32 + 2, self.ino) }
    pub fn size(&self) -> usize { self.size.load(Ordering::Acquire) }

    fn entry(&self) -> Result<(Fat32Volume, Option<u32>, Fat32Entry), Error> {
        if epoch(self.idx) != self.epoch { return Err("ESTALE"); }
        let vol = volume_at(self.idx).ok_or("Volumen FAT32 no montado")?;
        let loc = self.location.lock().clone();
        match loc {
            Location::Linked(parent, mut entry) => {
                dir_mut::refresh_entry(&vol, parent, &mut entry)?;
                Ok((vol, Some(parent), entry))
            }
            Location::Unlinked(entry) => Ok((vol, None, entry)),
        }
    }

    pub fn stat(&self) -> Result<(usize, bool), Error> {
        let _io = lock_fat32_io();
        let (_, parent, entry) = self.entry()?;
        self.size.store(entry.size as usize, Ordering::Release);
        Ok((entry.size as usize, parent.is_some()))
    }

    pub fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, Error> {
        let _io = lock_fat32_io();
        let (vol, _, entry) = self.entry()?;
        let (n, _, size) = dir_walk::read_entry(&vol, &entry, offset, dst)?;
        self.size.store(size, Ordering::Release);
        Ok(n)
    }

    fn publish(&self, first: u32, size: usize) {
        if let Location::Unlinked(entry) = &mut *self.location.lock() {
            entry.first_cluster = first;
            entry.size = size as u32;
        }
        self.size.store(size, Ordering::Release);
    }

    pub fn write(&self, offset: usize, src: &[u8], mapped: bool) -> Result<usize, Error> {
        let _io = lock_fat32_io();
        reap_locked()?;
        let (vol, parent, entry) = self.entry()?;
        let (n, first, size) = dir_mut::write_entry(&writable(vol)?, parent, &entry, offset, src, mapped)?;
        self.publish(first, size);
        Ok(n)
    }

    pub fn resize(&self, len: usize, grow_only: bool) -> Result<(usize, usize), Error> {
        let _io = lock_fat32_io();
        reap_locked()?;
        let (vol, parent, entry) = self.entry()?;
        let old = entry.size as usize;
        let new = if grow_only { old.max(len) } else { len };
        let first = dir_mut::resize_entry(&writable(vol)?, parent, &entry, new)?;
        self.publish(first, new);
        Ok((old, new))
    }
}

fn retire(idx: usize, canonical: &str, entry: Fat32Entry) {
    let key = (idx, entry_ino(canonical, 0));
    let binding = NAMES.lock().remove(&key);
    let id = (idx, binding.as_ref().map_or(key.1, |b| b.ino));
    if let Some(file) = binding.and_then(|b| b.file.upgrade()) {
        DISPLACED.lock().insert(id);
        *file.location.lock() = Location::Unlinked(entry);
    } else {
        DISPLACED.lock().remove(&id);
        if entry.first_cluster >= 2 {
            PENDING.lock().push((idx, epoch(idx), entry.first_cluster));
        }
    }
}

pub(super) fn unlink(idx: usize, vol: &Fat32Volume, rel: &str) -> Result<(), Error> {
    reap_locked()?;
    let (dir, path, entry) = resolve(vol, rel)?;
    let entry = entry.ok_or("Archivo no encontrado")?;
    if entry.is_dir { return Err("Es un directorio"); }
    dir_mut::mark_slots_deleted(vol, dir, entry.start_slot_idx, entry.slot_count)?;
    ino(idx, &path);
    retire(idx, &path, entry);
    reap_locked()
}

pub(crate) fn rename(old: &str, new: &str) -> Result<(), Error> {
    let _io = lock_fat32_io();
    let (idx, src) = split_mount_path(old).ok_or("Ruta FAT32 invalida")?;
    let (_, dst) = split_mount_path(new).filter(|(i, _)| *i == idx).ok_or("EXDEV")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    reap_locked()?;
    let (a, from, src) = resolve(&vol, src)?;
    let src = src.ok_or("Archivo no encontrado")?;
    let (b, to, dst_entry) = resolve(&vol, dst)?;
    if from.eq_ignore_ascii_case(&to) { return Ok(()); }
    if src.is_dir || dst_entry.as_ref().is_some_and(|e| e.is_dir) { return Err("Es un directorio"); }

    // Transfer the cluster chain, never truncate or copy it. All lookups
    // serialize here. Roll back the destination if retiring the source fails.
    let created = dst_entry.is_none();
    let target = match dst_entry {
        Some(e) => e,
        None => dir_mut::create_empty_file(&vol, dst)?,
    };
    let result = dir_mut::update_dir_entry_meta(&vol, b, &target, src.first_cluster, src.size)
        .and_then(|()| dir_mut::mark_slots_deleted(&vol, a, src.start_slot_idx, src.slot_count));
    if let Err(e) = result {
        if created {
            dir_mut::mark_slots_deleted(&vol, b, target.start_slot_idx, target.slot_count)?;
        } else {
            dir_mut::update_dir_entry_meta(&vol, b, &target, target.first_cluster, target.size)?;
        }
        return Err(e);
    }
    let src_ino = ino(idx, &from);
    if !created {
        ino(idx, &to);
        retire(idx, &to, target.clone());
    }
    let key = (idx, entry_ino(&from, 0));
    let source = NAMES.lock().remove(&key).unwrap_or(Binding { ino: src_ino, file: Weak::new() });
    let dest = (idx, entry_ino(&to, 0));
    if let Some(file) = source.file.upgrade() {
        *file.location.lock() = Location::Linked(b, target);
    }
    if dest.1 == source.ino {
        DISPLACED.lock().remove(&(idx, source.ino));
    } else {
        DISPLACED.lock().insert((idx, source.ino));
    }
    NAMES.lock().insert(dest, source);
    reap_locked()
}
