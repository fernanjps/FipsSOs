#![forbid(unsafe_code)]

//! Gestión de la Tabla de Asignación de Archivos FAT32 (entradas de 32 bits,
//! recorrido de cadenas de clústeres con detección $O(N)$ de ciclos, reserva
//! con rollback sin fugas y sincronización FAT1/FAT2).

use alloc::vec;
use alloc::vec::Vec;

use super::partition::{read_part_sector, write_part_sector};
use super::Fat32Volume;

pub const FAT32_MASK: u32 = 0x0FFF_FFFF;
pub const FAT32_FREE: u32 = 0x0000_0000;
pub const FAT32_BAD: u32 = 0x0FFF_FFF7;
pub const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
pub const FAT32_EOC_WRITE: u32 = 0x0FFF_FFFF;

const MAX_CHAIN_LEN: usize = 65536;

/// Conjunto hash de direccionamiento abierto $O(1)$ amortizado para detectar ciclos
/// en cadenas FAT32 en tiempo total $O(N)$ y memoria proporcional al tamaño real de la cadena.
/// Como los clústeres FAT32 válidos son siempre `>= 2`, el valor `0` actúa como centinela vacío.
struct ClusterHashSet {
    slots: Vec<u32>,
    count: usize,
}

impl ClusterHashSet {
    fn new() -> Self {
        Self {
            slots: vec![0u32; 16],
            count: 0,
        }
    }

    #[inline]
    fn hash_slot(cluster: u32, mask: usize) -> usize {
        (cluster.wrapping_mul(0x9E37_79B1) as usize) & mask
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let mut next = vec![0u32; new_cap];
        let mask = new_cap - 1;
        for &c in &self.slots {
            if c != 0 {
                let mut idx = Self::hash_slot(c, mask);
                while next[idx] != 0 {
                    idx = (idx + 1) & mask;
                }
                next[idx] = c;
            }
        }
        self.slots = next;
    }

    /// Inserta `cluster` (`>= 2`). Devuelve `false` si ya existía (ciclo detectado).
    fn insert(&mut self, cluster: u32) -> bool {
        if self.count * 2 >= self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_slot(cluster, mask);
        loop {
            let cur = self.slots[idx];
            if cur == 0 {
                self.slots[idx] = cluster;
                self.count += 1;
                return true;
            }
            if cur == cluster {
                return false;
            }
            idx = (idx + 1) & mask;
        }
    }
}

/// Lee la entrada de 32 bits de la tabla FAT1 para `cluster` (enmascarada con `0x0FFF_FFFF`).
pub fn read_fat_entry(vol: &Fat32Volume, cluster: u32) -> Result<u32, &'static str> {
    if cluster < 2 || (cluster - 2) >= vol.total_clusters {
        return Err("Numero de cluster fuera de rango en lectura FAT");
    }
    let byte_off = (cluster as u64) * 4;
    let rel_lba = vol.fat_begin_lba + (byte_off / 512);
    let in_sec = (byte_off % 512) as usize;

    let mut sec = [0u8; 512];
    read_part_sector(&vol.partition, rel_lba, &mut sec)?;
    let raw = u32::from_le_bytes([
        sec[in_sec],
        sec[in_sec + 1],
        sec[in_sec + 2],
        sec[in_sec + 3],
    ]);
    Ok(raw & FAT32_MASK)
}

/// Escribe `value` (28 bits bajos) preservando los 4 bits altos reservados y sincronizando FAT1/FAT2.
pub fn write_fat_entry(vol: &Fat32Volume, cluster: u32, value: u32) -> Result<(), &'static str> {
    if cluster < 2 || (cluster - 2) >= vol.total_clusters {
        return Err("Numero de cluster fuera de rango en escritura FAT");
    }
    let byte_off = (cluster as u64) * 4;
    let fat_sec_offset = byte_off / 512;
    let in_sec = (byte_off % 512) as usize;

    let mut originals = Vec::new();
    for fat_idx in 0..(vol.num_fats as u64) {
        let rel_lba = vol.fat_begin_lba + fat_idx * (vol.fat_size_sectors as u64) + fat_sec_offset;
        let mut sec = [0u8; 512];
        read_part_sector(&vol.partition, rel_lba, &mut sec)?;
        originals.push((rel_lba, sec));
    }
    for (idx, &(rel_lba, mut sec)) in originals.iter().enumerate() {
        let existing = u32::from_le_bytes([
            sec[in_sec],
            sec[in_sec + 1],
            sec[in_sec + 2],
            sec[in_sec + 3],
        ]);
        let updated = (existing & !FAT32_MASK) | (value & FAT32_MASK);
        sec[in_sec..in_sec + 4].copy_from_slice(&updated.to_le_bytes());
        if let Err(e) = write_part_sector(&vol.partition, rel_lba, &sec) {
            for (lba, old) in originals[..=idx].iter().rev() {
                let _ = write_part_sector(&vol.partition, *lba, old);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Recorre la cadena completa de clústeres usando un lector genérico con detección $O(N)$ de ciclos.
pub fn collect_chain_with<F>(
    start_cluster: u32,
    total_clusters: u32,
    mut read_next: F,
) -> Result<Vec<u32>, &'static str>
where
    F: FnMut(u32) -> Result<u32, &'static str>,
{
    let mut chain = Vec::new();
    let mut visited = ClusterHashSet::new();
    let mut cur = start_cluster & FAT32_MASK;
    let max_iters = (total_clusters as usize).min(MAX_CHAIN_LEN);

    for _ in 0..max_iters {
        if cur < 2 || cur >= FAT32_EOC_MIN {
            break;
        }
        if cur == FAT32_BAD {
            return Err("Cluster defectuoso (BAD) en cadena FAT32");
        }
        if (cur - 2) >= total_clusters || !visited.insert(cur) {
            return Err("Cadena FAT32 corrupta, ciclica o fuera de limites");
        }
        chain.push(cur);
        cur = read_next(cur)? & FAT32_MASK;
        if cur < 2 || (0x0fff_fff0..FAT32_BAD).contains(&cur) {
            return Err("Cadena FAT32 con enlace libre o reservado");
        }
    }
    if cur >= 2 && cur < FAT32_EOC_MIN && chain.len() >= max_iters {
        return Err("Cadena FAT32 excede limite maximo de clusters");
    }
    Ok(chain)
}

/// Recorre la cadena completa de clústeres comenzando en `start_cluster` en tiempo $O(N)$.
pub fn collect_chain(vol: &Fat32Volume, start_cluster: u32) -> Result<Vec<u32>, &'static str> {
    // Keep one sector only for this traversal, under the caller's I/O lock.
    // Consecutive clusters share 128 FAT entries per 512-byte sector.
    let mut sector = [0u8; 512];
    let mut loaded = None;
    collect_chain_with(start_cluster, vol.total_clusters, |c| {
        let lba = vol.fat_begin_lba + u64::from(c / 128);
        if loaded != Some(lba) {
            read_part_sector(&vol.partition, lba, &mut sector)?;
            loaded = Some(lba);
        }
        let off = (c % 128) as usize * 4;
        Ok(u32::from_le_bytes([sector[off], sector[off+1], sector[off+2], sector[off+3]]))
    })
}

fn find_free_cluster(vol: &Fat32Volume, start_hint: u32) -> Result<u32, &'static str> {
    let max_cluster = 2u32.saturating_add(vol.total_clusters);
    let hint = start_hint.clamp(2, max_cluster.saturating_sub(1));

    let ranges = [hint..max_cluster, 2..hint];
    let mut cached_lba = u64::MAX;
    let mut sec = [0u8; 512];

    for range in ranges {
        for c in range {
            let byte_off = (c as u64) * 4;
            let rel_lba = vol.fat_begin_lba + (byte_off / 512);
            let in_sec = (byte_off % 512) as usize;
            if rel_lba != cached_lba {
                read_part_sector(&vol.partition, rel_lba, &mut sec)?;
                cached_lba = rel_lba;
            }
            let val = u32::from_le_bytes([
                sec[in_sec],
                sec[in_sec + 1],
                sec[in_sec + 2],
                sec[in_sec + 3],
            ]) & FAT32_MASK;
            if val == FAT32_FREE {
                return Ok(c);
            }
        }
    }
    Err("Sin espacio libre en tabla FAT32")
}

/// Prefer the validated FSInfo hint. When it is absent/unknown count data
/// entries in FAT1, excluding both reserved entries and the sector padding.
pub fn free_clusters(vol: &Fat32Volume) -> Result<u32, &'static str> {
    let mut sec = [0u8; 512];
    if vol.fsinfo_sector != 0 && u64::from(vol.fsinfo_sector) < vol.fat_begin_lba {
        read_part_sector(&vol.partition, vol.fsinfo_sector.into(), &mut sec)?;
        let word = |off: usize| u32::from_le_bytes([sec[off], sec[off+1], sec[off+2], sec[off+3]]);
        if word(0) == 0x4161_5252 && word(484) == 0x6141_7272 && word(508) == 0xAA55_0000
            && word(488) < vol.total_clusters
        {
            return Ok(word(488));
        }
    }
    let mut free = 0;
    let limit = u64::from(vol.total_clusters) + 2;
    for sector in 0..limit.div_ceil(128) {
        read_part_sector(&vol.partition, vol.fat_begin_lba + sector, &mut sec)?;
        for (i, bytes) in sec.chunks_exact(4).enumerate() {
            let cluster = sector * 128 + i as u64;
            if (2..limit).contains(&cluster)
                && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & FAT32_MASK == 0
            {
                free += 1;
            }
        }
    }
    Ok(free)
}

fn update_fsinfo_delta(vol: &Fat32Volume, delta_free: i64, last_alloc: Option<u32>) {
    if vol.fsinfo_sector == 0 || (vol.fsinfo_sector as u64) >= vol.fat_begin_lba {
        return;
    }
    let mut sec = [0u8; 512];
    if read_part_sector(&vol.partition, vol.fsinfo_sector as u64, &mut sec).is_err() {
        return;
    }
    let lead = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
    let struc = u32::from_le_bytes([sec[484], sec[485], sec[486], sec[487]]);
    let trail = u32::from_le_bytes([sec[508], sec[509], sec[510], sec[511]]);
    if lead != 0x4161_5252 || struc != 0x6141_7272 || trail != 0xAA55_0000 {
        return;
    }
    let cur_free = u32::from_le_bytes([sec[488], sec[489], sec[490], sec[491]]);
    if cur_free != 0xFFFF_FFFF {
        let next_free = (cur_free as i64)
            .saturating_add(delta_free)
            .clamp(0, vol.total_clusters as i64) as u32;
        sec[488..492].copy_from_slice(&next_free.to_le_bytes());
    }
    if let Some(alloc_c) = last_alloc {
        sec[492..496].copy_from_slice(&alloc_c.to_le_bytes());
    }
    let _ = write_part_sector(&vol.partition, vol.fsinfo_sector as u64, &sec);
}

/// Reserva un nuevo clúster libre, lo marca `EOC` y lo enlaza al final de `prev_cluster` si existe.
/// Revierte la asignación si falla el enlace para evitar fugas de clústeres.
pub fn allocate_cluster(vol: &Fat32Volume, prev_cluster: Option<u32>) -> Result<u32, &'static str> {
    let hint = prev_cluster.map_or(2, |c| c.saturating_add(1));
    let new_cluster = find_free_cluster(vol, hint)?;
    write_fat_entry(vol, new_cluster, FAT32_EOC_WRITE)?;
    if let Some(prev) = prev_cluster {
        if let Err(e) = write_fat_entry(vol, prev, new_cluster) {
            let _ = write_fat_entry(vol, new_cluster, FAT32_FREE);
            return Err(e);
        }
    }
    update_fsinfo_delta(vol, -1, Some(new_cluster));
    Ok(new_cluster)
}

/// Garantiza que la cadena iniciada en `start_cluster` tenga al menos `needed` clústeres.
/// Si falla alguna reserva intermedia, libera todos los clústeres recién añadidos sin fugas.
pub fn ensure_chain_len(
    vol: &Fat32Volume,
    start_cluster: u32,
    needed: usize,
) -> Result<(Vec<u32>, usize), &'static str> {
    let mut chain = if start_cluster >= 2 && start_cluster < FAT32_EOC_MIN {
        collect_chain(vol, start_cluster)?
    } else {
        Vec::new()
    };
    if needed > MAX_CHAIN_LEN || needed > vol.total_clusters as usize {
        return Err("Sin espacio libre o excede limite FAT32");
    }
    let old_len = chain.len();
    if needed <= old_len {
        return Ok((chain, old_len));
    }
    let orig_tail = chain.last().copied();
    let mut added = Vec::new();
    let mut prev = orig_tail;
    for _ in old_len..needed {
        match allocate_cluster(vol, prev) {
            Ok(c) => {
                added.push(c);
                chain.push(c);
                prev = Some(c);
            }
            Err(e) => {
                if let Some(&first) = added.first() {
                    if let Some(tail) = orig_tail {
                        write_fat_entry(vol, tail, FAT32_EOC_WRITE)?;
                    }
                    free_chain(vol, first)?;
                }
                return Err(e);
            }
        }
    }
    Ok((chain, old_len))
}

/// Libera clústeres por encima de `keep` en una cadena existente (truncado seguro).
pub fn truncate_chain(vol: &Fat32Volume, start_cluster: u32, keep: usize) -> Result<u32, &'static str> {
    if start_cluster < 2 || start_cluster >= FAT32_EOC_MIN {
        return Ok(0);
    }
    if keep == 0 {
        free_chain(vol, start_cluster)?;
        return Ok(0);
    }
    let chain = collect_chain(vol, start_cluster)?;
    if chain.len() <= keep {
        return Ok(start_cluster);
    }
    write_fat_entry(vol, chain[keep - 1], FAT32_EOC_WRITE)?;
    let freed = &chain[keep..];
    for &c in freed {
        write_fat_entry(vol, c, FAT32_FREE)?;
    }
    update_fsinfo_delta(vol, freed.len() as i64, None);
    Ok(start_cluster)
}

/// Libera toda la cadena de clústeres a partir de `start_cluster` en FAT1 y FAT2.
pub fn free_chain(vol: &Fat32Volume, start_cluster: u32) -> Result<(), &'static str> {
    let chain = collect_chain(vol, start_cluster)?;
    for &c in &chain {
        write_fat_entry(vol, c, FAT32_FREE)?;
    }
    if !chain.is_empty() {
        update_fsinfo_delta(vol, chain.len() as i64, None);
    }
    Ok(())
}
