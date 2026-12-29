#![forbid(unsafe_code)]

//! Recorrido y lectura directa por clúster/sector en FAT32 (`linux_abi::fat32::dir_walk`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::fat_table::{collect_chain, read_fat_entry, FAT32_EOC_MIN};
use super::lfn::{assemble_lfn, decode_short_name, push_lfn_chunk, short_name_checksum};
use super::partition::{read_part_sector, write_part_sector};
use super::Fat32Volume;

pub const ATTR_READ_ONLY: u8 = 0x01;
pub const ATTR_VOLUME_ID: u8 = 0x08;
pub const ATTR_DIRECTORY: u8 = 0x10;
pub const ATTR_ARCHIVE: u8 = 0x20;
pub const ATTR_LONG_NAME: u8 = 0x0F;

const BOOTCFG_FILENAME: &str = "fipsos.cfg";
pub(crate) const BOOTCFG_RESERVED: &str = "Archivo reservado para la configuracion de arranque";

#[derive(Debug, Clone)]
pub struct Fat32Entry {
    pub name: String,
    pub short_name: String,
    pub is_dir: bool,
    pub first_cluster: u32,
    pub size: u32,
    pub start_slot_idx: usize,
    pub slot_count: usize,
}

pub(super) fn cluster_lba(vol: &Fat32Volume, cluster: u32) -> Result<u64, &'static str> {
    if cluster < 2 || (cluster - 2) >= vol.total_clusters {
        return Err("Cluster fuera de rango en datos FAT32");
    }
    Ok(vol.cluster_begin_lba + ((cluster - 2) as u64) * (vol.sectors_per_cluster as u64))
}

pub(super) fn read_cluster(vol: &Fat32Volume, cluster: u32) -> Result<Vec<u8>, &'static str> {
    let base = cluster_lba(vol, cluster)?;
    let spc = vol.sectors_per_cluster as usize;
    let mut buf = vec![0u8; spc * 512];
    for s in 0..spc {
        let mut sec = [0u8; 512];
        read_part_sector(&vol.partition, base + s as u64, &mut sec)?;
        buf[s * 512..(s + 1) * 512].copy_from_slice(&sec);
    }
    Ok(buf)
}

pub(super) fn write_cluster(vol: &Fat32Volume, cluster: u32, data: &[u8]) -> Result<(), &'static str> {
    let base = cluster_lba(vol, cluster)?;
    let spc = vol.sectors_per_cluster as usize;
    for s in 0..spc {
        let mut sec = [0u8; 512];
        let off = s * 512;
        if off < data.len() {
            let copy_len = (data.len() - off).min(512);
            sec[..copy_len].copy_from_slice(&data[off..off + copy_len]);
        }
        write_part_sector(&vol.partition, base + s as u64, &sec)?;
    }
    Ok(())
}

pub(super) fn protect_bootcfg(name: &str, entry: Option<&Fat32Entry>) -> Result<(), &'static str> {
    if name.eq_ignore_ascii_case(BOOTCFG_FILENAME)
        || entry.is_some_and(|e| {
            e.name.eq_ignore_ascii_case(BOOTCFG_FILENAME)
                || e.short_name.eq_ignore_ascii_case(BOOTCFG_FILENAME)
        })
    {
        return Err(BOOTCFG_RESERVED);
    }
    Ok(())
}

pub fn list_cluster_entries(
    vol: &Fat32Volume,
    dir_cluster: u32,
) -> Result<(Vec<u32>, Vec<Fat32Entry>), &'static str> {
    let target_clus = if dir_cluster < 2 { vol.root_cluster } else { dir_cluster };
    let chain = collect_chain(vol, target_clus)?;
    let mut entries = Vec::new();

    let mut lfn_slots = [(0u8, [0xFFFFu16; 13]); 20];
    let mut lfn_count = 0usize;
    let mut lfn_seen = 0usize;
    let mut lfn_start_slot = 0usize;
    let mut global_slot = 0usize;

    let max_dir_clus = (vol.total_clusters as usize).min(4096);
    'outer: for &clus in chain.iter().take(max_dir_clus) {
        if clus < 2 || clus >= FAT32_EOC_MIN {
            break;
        }
        let buf = read_cluster(vol, clus)?;
        for off in (0..buf.len()).step_by(32) {
            let raw = &buf[off..off + 32];
            if raw[0] == 0x00 {
                break 'outer;
            }
            if raw[0] == 0xE5 {
                lfn_count = 0;
                lfn_seen = 0;
                global_slot += 1;
                continue;
            }
            if raw[11] == ATTR_LONG_NAME {
                if (raw[0] & 0x40) != 0 {
                    lfn_slots = [(0u8, [0xFFFFu16; 13]); 20];
                    lfn_start_slot = global_slot;
                    lfn_count = ((raw[0] & 0x1F) as usize).min(20);
                    lfn_seen = 0;
                }
                if push_lfn_chunk(&mut lfn_slots, raw) > 0 {
                    lfn_seen += 1;
                } else {
                    lfn_count = 0;
                    lfn_seen = 0;
                }
                global_slot += 1;
                continue;
            }
            if (raw[11] & ATTR_VOLUME_ID) != 0 {
                lfn_count = 0;
                lfn_seen = 0;
                global_slot += 1;
                continue;
            }

            let short_name = decode_short_name(&raw[0..11]);
            let csum = short_name_checksum(&raw[0..11]);
            let valid_lfn = if lfn_count > 0 && lfn_seen == lfn_count {
                assemble_lfn(&lfn_slots, lfn_count, csum).filter(|s| !s.is_empty())
            } else {
                None
            };

            let (name, start_slot_idx, slot_count) = match valid_lfn {
                Some(lfn) if short_name != "." && short_name != ".." => {
                    (lfn, lfn_start_slot, lfn_count + 1)
                }
                _ => (short_name.clone(), global_slot, 1),
            };

            let hi = u16::from_le_bytes([raw[20], raw[21]]) as u32;
            let lo = u16::from_le_bytes([raw[26], raw[27]]) as u32;
            let first_cluster = ((hi << 16) | lo) & 0x0FFF_FFFF;
            let size = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
            let is_dir = (raw[11] & ATTR_DIRECTORY) != 0;

            entries.push(Fat32Entry {
                name,
                short_name,
                is_dir,
                first_cluster,
                size,
                start_slot_idx,
                slot_count,
            });
            lfn_count = 0;
            lfn_seen = 0;
            global_slot += 1;
        }
    }
    Ok((chain, entries))
}

fn find_entry<'a>(entries: &'a [Fat32Entry], name: &str) -> Option<&'a Fat32Entry> {
    entries
        .iter()
        .find(|e| e.name == name || e.short_name == name)
        .or_else(|| {
            entries.iter().find(|e| {
                e.name.eq_ignore_ascii_case(name) || e.short_name.eq_ignore_ascii_case(name)
            })
        })
}

/// Resuelve `(directorio_padre_cluster, nombre_final, entrada_existente)` desde ruta relativa.
pub fn resolve_parent_and_entry(
    vol: &Fat32Volume,
    rel_path: &str,
) -> Result<(u32, String, Option<Fat32Entry>), &'static str> {
    resolve_canonical(vol, rel_path, None)
}

pub(super) fn resolve_canonical(
    vol: &Fat32Volume, rel_path: &str, mut canonical: Option<&mut String>,
) -> Result<(u32, String, Option<Fat32Entry>), &'static str> {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok((
            vol.root_cluster,
            String::new(),
            Some(Fat32Entry {
                name: String::from("/"),
                short_name: String::from("/"),
                is_dir: true,
                first_cluster: vol.root_cluster,
                size: 0,
                start_slot_idx: 0,
                slot_count: 0,
            }),
        ));
    }

    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() > 32 {
        return Err("Ruta FAT32 demasiado profunda");
    }
    let mut cur_dir = vol.root_cluster;

    for (idx, &seg) in parts.iter().enumerate() {
        if cur_dir < 2 || cur_dir >= FAT32_EOC_MIN {
            break;
        }
        let (_chain, entries) = list_cluster_entries(vol, cur_dir)?;
        let found = find_entry(&entries, seg).cloned();
        if let Some(path) = canonical.as_mut() {
            if !path.is_empty() { path.push('/'); }
            path.push_str(found.as_ref().map_or(seg, |e| e.name.as_str()));
        }
        if idx + 1 == parts.len() {
            return Ok((cur_dir, String::from(seg), found));
        }
        match found {
            Some(dir) if dir.is_dir => {
                cur_dir = if dir.first_cluster < 2 || dir.first_cluster >= FAT32_EOC_MIN {
                    vol.root_cluster
                } else {
                    dir.first_cluster
                };
            }
            _ => return Err("Directorio padre no encontrado en FAT32"),
        }
    }
    Err("Ruta vacia")
}

/// Lee directamente `[offset .. offset + dst.len())` por sector/clúster sin cargar el archivo entero.
/// Devuelve `(bytes_leidos, first_cluster, file_size)`.
pub fn read_file_range(
    vol: &Fat32Volume,
    rel_path: &str,
    offset: usize,
    dst: &mut [u8],
) -> Result<(usize, u32, usize), &'static str> {
    let (_, _, entry) = resolve_parent_and_entry(vol, rel_path)?;
    let entry = entry.ok_or("Archivo no encontrado en FAT32")?;
    if entry.is_dir {
        return Err("Es un directorio");
    }
    read_entry(vol, &entry, offset, dst)
}

pub(super) fn read_entry(
    vol: &Fat32Volume, entry: &Fat32Entry, offset: usize, dst: &mut [u8],
) -> Result<(usize, u32, usize), &'static str> {
    let file_size = entry.size as usize;
    if dst.is_empty() || offset >= file_size || entry.first_cluster < 2 || entry.first_cluster >= FAT32_EOC_MIN {
        return Ok((0, entry.first_cluster, file_size));
    }

    let chain = collect_chain(vol, entry.first_cluster)?;
    let bpc = vol.sectors_per_cluster as usize * 512;
    let bounded_size = file_size.min(chain.len().saturating_mul(bpc));
    if offset >= bounded_size {
        return Ok((0, entry.first_cluster, bounded_size));
    }

    let to_read = (bounded_size - offset).min(dst.len());
    let mut done = 0usize;
    let mut sec_buf = [0u8; 512];
    while done < to_read {
        let pos = offset + done;
        let clus_idx = pos / bpc;
        let in_clus = pos % bpc;
        let sec_in_clus = in_clus / 512;
        let in_sec = in_clus % 512;
        let take = (512 - in_sec).min(to_read - done);
        let base_lba = cluster_lba(vol, chain[clus_idx])?;
        read_part_sector(&vol.partition, base_lba + sec_in_clus as u64, &mut sec_buf)?;
        dst[done..done + take].copy_from_slice(&sec_buf[in_sec..in_sec + take]);
        done += take;
    }
    Ok((done, entry.first_cluster, bounded_size))
}

pub fn read_file_bytes(vol: &Fat32Volume, rel_path: &str, via_http: bool) -> Result<Vec<u8>, &'static str> {
    let (_, name, entry) = resolve_parent_and_entry(vol, rel_path)?;
    if via_http {
        protect_bootcfg(&name, entry.as_ref())?;
    }
    let entry = entry.ok_or("Archivo no encontrado en FAT32")?;
    if entry.is_dir {
        return Err("Es un directorio");
    }
    if entry.size == 0 || entry.first_cluster < 2 || entry.first_cluster >= FAT32_EOC_MIN {
        return Ok(Vec::new());
    }
    let chain = collect_chain(vol, entry.first_cluster)?;
    let bpc = vol.sectors_per_cluster as usize * 512;
    let bounded_size = (entry.size as usize).min(chain.len().saturating_mul(bpc));
    let mut out = Vec::with_capacity(bounded_size);
    let mut remaining = bounded_size;
    for clus in chain.into_iter().take(vol.total_clusters as usize) {
        if remaining == 0 || clus < 2 || clus >= FAT32_EOC_MIN {
            break;
        }
        let cbuf = read_cluster(vol, clus)?;
        let take = remaining.min(cbuf.len());
        out.extend_from_slice(&cbuf[..take]);
        remaining -= take;
    }
    Ok(out)
}

pub(super) fn read_small_file(vol: &Fat32Volume, rel: &str, dst: &mut [u8]) -> Result<usize, &'static str> {
    let (_, _, entry) = resolve_parent_and_entry(vol, rel)?;
    let entry = entry.ok_or("Archivo no encontrado en FAT32")?;
    let size = entry.size as usize;
    if entry.is_dir || size > dst.len() {
        return Err("Archivo fuera del limite de lectura");
    }
    let mut cluster = entry.first_cluster;
    let mut offset = 0;
    while offset < size {
        let data = read_cluster(vol, cluster)?;
        let count = data.len().min(size - offset);
        if count == 0 {
            return Err("Cluster FAT32 sin datos");
        }
        dst[offset..offset + count].copy_from_slice(&data[..count]);
        offset += count;
        cluster = read_fat_entry(vol, cluster)?;
    }
    if size != 0 && cluster < FAT32_EOC_MIN {
        return Err("Cadena FAT32 inconsistente con el tamano del archivo");
    }
    Ok(size)
}
