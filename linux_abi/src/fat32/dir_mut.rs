#![forbid(unsafe_code)]

//! Mutaciones FAT32 sin fugas de clústeres: escritura directa por rango/clúster,
//! truncado streaming, creación LFN en lote con marcador `0x00` correcto, `mkdir` y `unlink`.

use alloc::vec;
use alloc::vec::Vec;

use super::dir_walk::{
    cluster_lba, list_cluster_entries, protect_bootcfg, read_cluster, resolve_parent_and_entry,
    write_cluster, Fat32Entry, ATTR_ARCHIVE, ATTR_DIRECTORY,
};
use super::fat_table::{
    allocate_cluster, collect_chain, ensure_chain_len, free_chain, truncate_chain, write_fat_entry,
    FAT32_EOC_WRITE,
};
use super::lfn::{
    build_83_record, build_lfn_records, build_short_name_83, current_dos_date_time,
    short_name_checksum,
};
use super::partition::{read_part_sector, write_part_sector};
use super::Fat32Volume;

fn find_contiguous_slots(free_map: &[bool], needed: usize) -> Option<usize> {
    let mut run = 0usize;
    for (idx, &is_free) in free_map.iter().enumerate() {
        run = if is_free { run + 1 } else { 0 };
        if run == needed {
            return Some(idx + 1 - needed);
        }
    }
    None
}

/// Escribe un conjunto contiguo de entradas LFN+8.3 en el directorio leyendo/escribiendo
/// cada clúster afectado **una sola vez**, respetando y actualizando el marcador fin `0x00`.
fn write_slot_records(
    vol: &Fat32Volume,
    dir_cluster: u32,
    records: &[[u8; 32]],
) -> Result<(), &'static str> {
    if records.is_empty() {
        return Ok(());
    }
    let mut chain = collect_chain(vol, dir_cluster)?;
    let bpc = vol.sectors_per_cluster as usize * 512;
    let slots_per_clus = bpc / 32;
    let needed = records.len();

    // Escanea hasta el primer marcador `0x00` (fin real del directorio).
    let mut reusable_before_end = Vec::new();
    let mut first_zero_slot: Option<usize> = None;
    'scan: for (c_idx, &c) in chain.iter().enumerate() {
        let buf = read_cluster(vol, c)?;
        for s_idx in 0..slots_per_clus {
            let b0 = buf[s_idx * 32];
            if b0 == 0x00 {
                first_zero_slot = Some(c_idx * slots_per_clus + s_idx);
                break 'scan;
            }
            reusable_before_end.push(b0 == 0xE5);
        }
    }

    let old_end = first_zero_slot.unwrap_or(chain.len() * slots_per_clus);
    let mut start_slot = find_contiguous_slots(&reusable_before_end, needed);
    let mut crosses_old_end = false;

    let orig_tail = chain.last().copied().ok_or("Directorio padre vacio")?;
    let mut newly_allocated = Vec::new();
    if start_slot.is_none() {
        let trailing_deleted = reusable_before_end
            .iter()
            .rev()
            .take_while(|&&is_del| is_del)
            .count();
        let candidate = old_end - trailing_deleted;
        let end_slot = candidate + needed;
        let zeroed = vec![0u8; bpc];
        while chain.len() * slots_per_clus < end_slot {
            if newly_allocated.len() >= 4 {
                break;
            }
            let last = *chain.last().unwrap_or(&orig_tail);
            let extra = match allocate_cluster(vol, Some(last)) {
                Ok(c) => c,
                Err(e) => {
                    rollback_dir_alloc(vol, orig_tail, &newly_allocated);
                    return Err(e);
                }
            };
            if let Err(e) = write_cluster(vol, extra, &zeroed) {
                newly_allocated.push(extra);
                rollback_dir_alloc(vol, orig_tail, &newly_allocated);
                return Err(e);
            }
            newly_allocated.push(extra);
            chain.push(extra);
        }
        if chain.len() * slots_per_clus < end_slot {
            rollback_dir_alloc(vol, orig_tail, &newly_allocated);
            return Err("Sin espacio contiguo para entradas de directorio FAT32");
        }
        start_slot = Some(candidate);
        crosses_old_end = end_slot > old_end;
    }

    let start = start_slot.unwrap();
    let end = start + needed;
    let total_slots = chain.len() * slots_per_clus;
    let need_zero_sentinel = crosses_old_end && end < total_slots;

    let first_c = start / slots_per_clus;
    let last_c = if need_zero_sentinel {
        end / slots_per_clus
    } else {
        (end - 1) / slots_per_clus
    };

    let mut originals = Vec::new();
    let result = (|| {
        for c_idx in first_c..=last_c {
            let clus = *chain.get(c_idx).ok_or("Indice de cluster fuera de rango")?;
            let mut buf = read_cluster(vol, clus)?;
            originals.push((clus, buf.clone()));
            let clus_slot_base = c_idx * slots_per_clus;
            let clus_slot_end = clus_slot_base + slots_per_clus;

            let copy_from = start.max(clus_slot_base);
            let copy_to = end.min(clus_slot_end);
            for g in copy_from..copy_to {
                let off = (g - clus_slot_base) * 32;
                buf[off..off + 32].copy_from_slice(&records[g - start]);
            }
            if need_zero_sentinel && end >= clus_slot_base && end < clus_slot_end {
                let off = (end - clus_slot_base) * 32;
                buf[off..off + 32].fill(0);
            }
            write_cluster(vol, clus, &buf)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for (cluster, original) in originals.iter().rev() {
            write_cluster(vol, *cluster, original)?;
        }
        rollback_dir_alloc(vol, orig_tail, &newly_allocated);
        return Err(e);
    }
    Ok(())
}

fn rollback_dir_alloc(vol: &Fat32Volume, orig_tail: u32, newly_allocated: &[u32]) {
    if let Some(&first) = newly_allocated.first() {
        if write_fat_entry(vol, orig_tail, FAT32_EOC_WRITE).is_ok() {
            let _ = free_chain(vol, first);
        }
    }
}

/// Marca borrados (`0xE5`) todos los slots `[start_slot .. start_slot + count)` por clúster en lote.
pub(super) fn mark_slots_deleted(
    vol: &Fat32Volume,
    dir_cluster: u32,
    start_slot: usize,
    count: usize,
) -> Result<(), &'static str> {
    if count == 0 {
        return Ok(());
    }
    let chain = collect_chain(vol, dir_cluster)?;
    let slots_per_clus = (vol.sectors_per_cluster as usize * 512) / 32;
    let end_slot = start_slot + count;
    let first_c = start_slot / slots_per_clus;
    let last_c = ((end_slot - 1) / slots_per_clus).min(chain.len().saturating_sub(1));

    let mut updates = Vec::new();
    for c_idx in first_c..=last_c {
        let clus = chain[c_idx];
        let original = read_cluster(vol, clus)?;
        let mut buf = original.clone();
        let base = c_idx * slots_per_clus;
        for g in start_slot.max(base)..end_slot.min(base + slots_per_clus) {
            buf[(g - base) * 32] = 0xE5;
        }
        updates.push((clus, original, buf));
    }
    for (i, (clus, _, data)) in updates.iter().enumerate() {
        if let Err(e) = write_cluster(vol, *clus, data) {
            for (c, before, _) in updates[..=i].iter().rev() {
                write_cluster(vol, *c, before)?;
            }
            return Err(e);
        }
    }
    Ok(())
}

// Directory slots do not move on growth. A rename changes the recorded
// parent and slot under FAT32_IO_LOCK before any subsequent descriptor I/O.
fn read_entry_slot(vol: &Fat32Volume, parent_dir: u32, entry: &Fat32Entry)
    -> Result<(u64, usize, [u8; 512]), &'static str>
{
    let entry_slot = entry.start_slot_idx + entry.slot_count.saturating_sub(1);
    let chain = collect_chain(vol, parent_dir)?;
    let slots_per_clus = (vol.sectors_per_cluster as usize * 512) / 32;
    let clus = *chain
        .get(entry_slot / slots_per_clus)
        .ok_or("Slot de entrada fuera de rango")?;
    let pos = (entry_slot % slots_per_clus) * 32;
    let lba = cluster_lba(vol, clus)? + (pos / 512) as u64;
    let off = pos % 512;
    let mut buf = [0; 512];
    read_part_sector(&vol.partition, lba, &mut buf)?;
    let raw = &buf[off..off + 32];
    if matches!(raw[0], 0 | 0xe5) || raw[11] & (ATTR_DIRECTORY | super::dir_walk::ATTR_VOLUME_ID) != 0
        || super::lfn::decode_short_name(&raw[..11]) != entry.short_name
    {
        return Err("ESTALE");
    }
    Ok((lba, off, buf))
}

pub(super) fn refresh_entry(vol: &Fat32Volume, dir: u32, entry: &mut Fat32Entry) -> Result<(), &'static str> {
    let (_, off, buf) = read_entry_slot(vol, dir, entry)?;
    let r = &buf[off..off + 32];
    entry.first_cluster = u32::from_le_bytes([r[26], r[27], r[20], r[21]]) & 0x0fff_ffff;
    entry.size = u32::from_le_bytes([r[28], r[29], r[30], r[31]]);
    Ok(())
}

pub(super) fn update_dir_entry_meta(
    vol: &Fat32Volume,
    parent_dir: u32,
    entry: &Fat32Entry,
    first_cluster: u32,
    size: u32,
) -> Result<(), &'static str> {
    let (lba, off, mut buf) = read_entry_slot(vol, parent_dir, entry)?;
    let (dos_date, dos_time) = current_dos_date_time();
    let hi = (((first_cluster & 0x0FFF_FFFF) >> 16) as u16).to_le_bytes();
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    buf[off + 18..off + 20].copy_from_slice(&dos_date.to_le_bytes());
    buf[off + 20..off + 22].copy_from_slice(&hi);
    buf[off + 22..off + 24].copy_from_slice(&dos_time.to_le_bytes());
    buf[off + 24..off + 26].copy_from_slice(&dos_date.to_le_bytes());
    buf[off + 26..off + 28].copy_from_slice(&lo);
    buf[off + 28..off + 32].copy_from_slice(&size.to_le_bytes());
    write_part_sector(&vol.partition, lba, &buf)
}

/// Rellena con ceros el rango `[start .. end)` en los clústeres de `chain` sector a sector.
fn zero_chain_range(
    vol: &Fat32Volume,
    chain: &[u32],
    start: usize,
    end: usize,
) -> Result<(), &'static str> {
    if start >= end {
        return Ok(());
    }
    let bpc = vol.sectors_per_cluster as usize * 512;
    let zeros = [0u8; 512];
    let mut sec_buf = [0u8; 512];
    let mut pos = start;
    while pos < end {
        let clus_idx = pos / bpc;
        let in_clus = pos % bpc;
        let sec_in_clus = in_clus / 512;
        let in_sec = in_clus % 512;
        let step = (512 - in_sec).min(end - pos);
        let lba = cluster_lba(vol, chain[clus_idx])? + sec_in_clus as u64;
        if in_sec == 0 && step == 512 {
            write_part_sector(&vol.partition, lba, &zeros)?;
        } else {
            read_part_sector(&vol.partition, lba, &mut sec_buf)?;
            sec_buf[in_sec..in_sec + step].fill(0);
            write_part_sector(&vol.partition, lba, &sec_buf)?;
        }
        pos += step;
    }
    Ok(())
}

/// Crea un archivo regular vacío (0 bytes, `first_cluster = 0`) en el directorio padre.
pub fn create_empty_file(vol: &Fat32Volume, rel_path: &str) -> Result<Fat32Entry, &'static str> {
    let (parent_dir, name, existing) = resolve_parent_and_entry(vol, rel_path)?;
    if name.is_empty() || name == "." || name == ".." {
        return Err("Nombre de archivo invalido");
    }
    if let Some(e) = existing {
        if e.is_dir {
            return Err("Es un directorio");
        }
        return Ok(e);
    }
    let (_, siblings) = list_cluster_entries(vol, parent_dir)?;
    let raw83 = build_short_name_83(&name, &siblings);
    let csum = short_name_checksum(&raw83);
    let mut records = build_lfn_records(&name, csum);
    records.push(build_83_record(&raw83, ATTR_ARCHIVE, 0, 0));
    write_slot_records(vol, parent_dir, &records)?;
    let (_, _, created) = resolve_parent_and_entry(vol, rel_path)?;
    created.ok_or("Entrada recien creada no visible en FAT32")
}

/// Escribe directamente `src` en `[offset .. offset + src.len())` por clúster/sector sin VMO temporal.
/// Si `cap_to_size` es `true` (writeback de `page_cache`), nunca extiende el tamaño lógico del archivo.
/// Devuelve `(bytes_escritos, first_cluster, nuevo_tamano)`.
pub fn write_file_range(
    vol: &Fat32Volume,
    rel_path: &str,
    offset: usize,
    src: &[u8],
    cap_to_size: bool,
) -> Result<(usize, u32, usize), &'static str> {
    let (parent_dir, _name, existing) = resolve_parent_and_entry(vol, rel_path)?;
    let entry = existing.ok_or("Archivo no encontrado en FAT32")?;
    if entry.is_dir {
        return Err("Es un directorio");
    }

    write_entry(vol, Some(parent_dir), &entry, offset, src, cap_to_size)
}

pub(super) fn write_entry(
    vol: &Fat32Volume, parent_dir: Option<u32>, entry: &Fat32Entry, offset: usize,
    src: &[u8], cap_to_size: bool,
) -> Result<(usize, u32, usize), &'static str> {
    let old_size = entry.size as usize;
    let write_len = if cap_to_size {
        old_size.saturating_sub(offset).min(src.len())
    } else {
        src.len()
    };
    if write_len == 0 {
        return Ok((0, entry.first_cluster, old_size));
    }

    let end_off = offset
        .checked_add(write_len)
        .filter(|&e| e <= u32::MAX as usize)
        .ok_or("Tamano excede limite FAT32 de 4 GiB")?;
    let new_size = old_size.max(end_off);
    let bpc = vol.sectors_per_cluster as usize * 512;
    let needed_clusters = new_size.div_ceil(bpc);

    let (chain, old_chain_len) = ensure_chain_len(vol, entry.first_cluster, needed_clusters)?;
    let new_first = chain.first().copied().unwrap_or(0);

    let write_res = (|| -> Result<(), &'static str> {
        if offset > old_size {
            zero_chain_range(vol, &chain, old_size, offset)?;
        }
        let mut sec_buf = [0u8; 512];
        let mut done = 0usize;
        while done < write_len {
            let pos = offset + done;
            let clus_idx = pos / bpc;
            let in_clus = pos % bpc;
            let sec_in_clus = in_clus / 512;
            let in_sec = in_clus % 512;
            let step = (512 - in_sec).min(write_len - done);
            let lba = cluster_lba(vol, chain[clus_idx])? + sec_in_clus as u64;
            if in_sec == 0 && step == 512 {
                sec_buf.copy_from_slice(&src[done..done + 512]);
                write_part_sector(&vol.partition, lba, &sec_buf)?;
            } else {
                read_part_sector(&vol.partition, lba, &mut sec_buf)?;
                sec_buf[in_sec..in_sec + step].copy_from_slice(&src[done..done + step]);
                write_part_sector(&vol.partition, lba, &sec_buf)?;
            }
            done += step;
        }
        // Si extendimos clústeres nuevos, cero-rellenar la cola del último clúster nuevo para no exponer basura previa.
        if new_size > old_size && chain.len() > old_chain_len {
            let tail_end = chain.len() * bpc;
            let tail_start = new_size.max(old_chain_len * bpc);
            if tail_start < tail_end {
                zero_chain_range(vol, &chain, tail_start, tail_end)?;
            }
        }
        parent_dir.map_or(Ok(()), |dir| update_dir_entry_meta(vol, dir, entry, new_first, new_size as u32))
    })();

    if let Err(e) = write_res {
        if chain.len() > old_chain_len && new_first >= 2 {
            let _ = truncate_chain(vol, new_first, old_chain_len);
        }
        return Err(e);
    }

    Ok((write_len, new_first, new_size))
}

/// Trunca o extiende con ceros un archivo FAT32 directamente por clúster. Devuelve el `first_cluster` final.
pub fn truncate_file_size(
    vol: &Fat32Volume,
    rel_path: &str,
    new_len: usize,
) -> Result<u32, &'static str> {
    if new_len > u32::MAX as usize {
        return Err("Tamano excede limite FAT32 de 4 GiB");
    }
    let (parent_dir, _, existing) = resolve_parent_and_entry(vol, rel_path)?;
    let entry = existing.ok_or("Archivo no encontrado en FAT32")?;
    if entry.is_dir {
        return Err("Es un directorio");
    }
    resize_entry(vol, Some(parent_dir), &entry, new_len)
}

pub(super) fn resize_entry(
    vol: &Fat32Volume, parent_dir: Option<u32>, entry: &Fat32Entry, new_len: usize,
) -> Result<u32, &'static str> {
    if new_len > u32::MAX as usize { return Err("Tamano excede limite FAT32 de 4 GiB"); }
    let old_size = entry.size as usize;
    if new_len == old_size {
        return Ok(entry.first_cluster);
    }
    let bpc = vol.sectors_per_cluster as usize * 512;

    if new_len < old_size {
        let keep = if new_len == 0 { 0 } else { new_len.div_ceil(bpc) };
        let new_first = if keep == 0 { 0 } else { entry.first_cluster };
        parent_dir.map_or(Ok(()), |dir| update_dir_entry_meta(vol, dir, entry, new_first, new_len as u32))?;
        if entry.first_cluster >= 2 {
            truncate_chain(vol, entry.first_cluster, keep)?;
        }
        return Ok(new_first);
    }

    let needed = new_len.div_ceil(bpc);
    let (chain, old_chain_len) = ensure_chain_len(vol, entry.first_cluster, needed)?;
    let new_first = chain.first().copied().unwrap_or(0);
    let ext_res = (|| -> Result<(), &'static str> {
        zero_chain_range(vol, &chain, old_size, new_len)?;
        parent_dir.map_or(Ok(()), |dir| update_dir_entry_meta(vol, dir, entry, new_first, new_len as u32))
    })();
    if let Err(e) = ext_res {
        if chain.len() > old_chain_len && new_first >= 2 {
            let _ = truncate_chain(vol, new_first, old_chain_len);
        }
        return Err(e);
    }
    Ok(new_first)
}

fn write_data_chain(vol: &Fat32Volume, data: &[u8]) -> Result<u32, &'static str> {
    if data.is_empty() {
        return Ok(0);
    }
    let bpc = vol.sectors_per_cluster as usize * 512;
    let needed = data.len().div_ceil(bpc);
    let mut first = 0u32;
    let mut prev: Option<u32> = None;

    for idx in 0..needed {
        let clus = match allocate_cluster(vol, prev) {
            Ok(c) => c,
            Err(e) => {
                if first >= 2 {
                    let _ = free_chain(vol, first);
                }
                return Err(e);
            }
        };
        if first == 0 {
            first = clus;
        }
        let start = idx * bpc;
        let end = (start + bpc).min(data.len());
        if let Err(e) = write_cluster(vol, clus, &data[start..end]) {
            let _ = free_chain(vol, first);
            return Err(e);
        }
        prev = Some(clus);
    }
    Ok(first)
}

pub fn write_file_bytes(
    vol: &Fat32Volume,
    rel_path: &str,
    data: &[u8],
    via_http: bool,
) -> Result<(), &'static str> {
    let (parent_dir, name, existing) = resolve_parent_and_entry(vol, rel_path)?;
    if via_http {
        protect_bootcfg(&name, existing.as_ref())?;
    }
    if name.is_empty() || name == "." || name == ".." {
        return Err("Nombre de archivo invalido");
    }
    if let Some(ref e) = existing {
        if e.is_dir {
            return Err("Es un directorio");
        }
    }

    let new_first_clus = write_data_chain(vol, data)?;
    if let Some(old) = existing {
        let old_clus = old.first_cluster;
        if let Err(e) = update_dir_entry_meta(vol, parent_dir, &old, new_first_clus, data.len() as u32) {
            if new_first_clus >= 2 {
                let _ = free_chain(vol, new_first_clus);
            }
            return Err(e);
        }
        if old_clus >= 2 {
            let _ = free_chain(vol, old_clus);
        }
        return Ok(());
    }

    let res = (|| -> Result<(), &'static str> {
        let (_, siblings) = list_cluster_entries(vol, parent_dir)?;
        let raw83 = build_short_name_83(&name, &siblings);
        let csum = short_name_checksum(&raw83);
        let mut records = build_lfn_records(&name, csum);
        records.push(build_83_record(&raw83, ATTR_ARCHIVE, new_first_clus, data.len() as u32));
        write_slot_records(vol, parent_dir, &records)
    })();
    if let Err(e) = res {
        if new_first_clus >= 2 {
            let _ = free_chain(vol, new_first_clus);
        }
        return Err(e);
    }
    Ok(())
}

pub fn create_directory(vol: &Fat32Volume, rel_path: &str) -> Result<(), &'static str> {
    let (parent_dir, name, existing) = resolve_parent_and_entry(vol, rel_path)?;
    if name.is_empty() || name == "." || name == ".." || existing.is_some() {
        return Err("Directorio ya existe o nombre invalido");
    }

    let new_clus = allocate_cluster(vol, None)?;
    let res = (|| -> Result<(), &'static str> {
        let mut dir_buf = vec![0u8; vol.sectors_per_cluster as usize * 512];
        let dot_raw = *b".          ";
        let dotdot_raw = *b"..         ";
        let parent_dotdot = if parent_dir == vol.root_cluster { 0 } else { parent_dir };
        dir_buf[0..32].copy_from_slice(&build_83_record(&dot_raw, ATTR_DIRECTORY, new_clus, 0));
        dir_buf[32..64].copy_from_slice(&build_83_record(&dotdot_raw, ATTR_DIRECTORY, parent_dotdot, 0));
        write_cluster(vol, new_clus, &dir_buf)?;

        let (_, siblings) = list_cluster_entries(vol, parent_dir)?;
        let raw83 = build_short_name_83(&name, &siblings);
        let csum = short_name_checksum(&raw83);
        let mut records = build_lfn_records(&name, csum);
        records.push(build_83_record(&raw83, ATTR_DIRECTORY, new_clus, 0));
        write_slot_records(vol, parent_dir, &records)
    })();
    if let Err(e) = res {
        let _ = free_chain(vol, new_clus);
        return Err(e);
    }
    Ok(())
}

pub fn remove_entry(vol: &Fat32Volume, rel_path: &str, expect_dir: bool) -> Result<(), &'static str> {
    let (parent_dir, name, existing) = resolve_parent_and_entry(vol, rel_path)?;
    if name.is_empty() || name == "." || name == ".." {
        return Err("Operacion no permitida sobre entrada especial FAT32");
    }
    let entry = existing.ok_or("Entrada no encontrada en FAT32")?;
    if expect_dir && !entry.is_dir {
        return Err("No es un directorio");
    }
    if !expect_dir && entry.is_dir {
        return Err("Es un directorio");
    }
    if expect_dir && entry.first_cluster >= 2 {
        let (_, children) = list_cluster_entries(vol, entry.first_cluster)?;
        if children.iter().any(|c| c.name != "." && c.name != "..") {
            return Err("Directorio no vacio");
        }
    }
    mark_slots_deleted(vol, parent_dir, entry.start_slot_idx, entry.slot_count)?;
    if entry.first_cluster >= 2 {
        free_chain(vol, entry.first_cluster)?;
    }
    Ok(())
}
