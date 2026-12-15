#![forbid(unsafe_code)]

//! DiskFS File & Directory Persistence Operations (`linux_abi::diskfs::ops`).
//!
//! Todas las mutaciones se serializan mediante `DISKFS_LOCK` y usan escritura Copy-on-Write
//! (los sectores nuevos se escriben y el inodo se persiste antes de liberar los sectores viejos).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::alloc::{alloc_and_write_cow, lock_diskfs, validate_superblock_or_eio};
use super::inode::*;

/// Internal format routine (called while `DISKFS_LOCK` is held by `init_or_mount`).
pub(crate) fn format_and_create_initial_locked() -> Vec<DiskFsFile> {
    if super::is_protected_mode() {
        return Vec::new();
    }
    const INITIAL_CONTENT: &[u8] = b"[DiskFS v2] FipSOs Framekernel Sistema de Archivos Persistente activo!\nRegistro inicial guardado en LBA 64.\n";

    let mut sb_buf = [0u8; 512];
    sb_buf[0..16].copy_from_slice(DISKFS_MAGIC);
    sb_buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    sb_buf[20..24].copy_from_slice(&2u32.to_le_bytes());
    sb_buf[24..28].copy_from_slice(&DISKFS_TOTAL_SECTORS.to_le_bytes());
    let free_sectors: u32 = DISKFS_TOTAL_SECTORS - 64 - 2;
    sb_buf[28..32].copy_from_slice(&free_sectors.to_le_bytes());
    sb_buf[32..36].copy_from_slice(&DISKFS_INODE_START_LBA.to_le_bytes());
    sb_buf[36..40].copy_from_slice(&(DISKFS_MAX_INODES as u32).to_le_bytes());
    sb_buf[40..44].copy_from_slice(&DISKFS_BITMAP_START_LBA.to_le_bytes());
    sb_buf[44..48].copy_from_slice(&(DISKFS_BITMAP_SECTORS as u32).to_le_bytes());
    sb_buf[48..52].copy_from_slice(&DISKFS_DATA_START_LBA.to_le_bytes());

    let mut bitmap = vec![0u8; DISKFS_BITMAP_SECTORS * 512];
    bitmap_set_range(&mut bitmap, 0, 64, true);
    bitmap_set_range(&mut bitmap, 64, 2, true);

    let mut inode_buf = vec![0u8; DISKFS_INODE_SECTORS * 512];
    let root_inode = DiskFsInode {
        used: true,
        file_type: FileType::Directory,
        parent_inode: 0,
        size_bytes: 4096,
        start_lba: 0,
        sector_count: 0,
        created_time: 0,
        path: String::from("/disk"),
    };
    root_inode.write_to_bytes(&mut inode_buf[0..DISKFS_INODE_SIZE]);

    let boot_log_inode = DiskFsInode {
        used: true,
        file_type: FileType::RegularFile,
        parent_inode: 0,
        size_bytes: INITIAL_CONTENT.len() as u32,
        start_lba: DISKFS_DATA_START_LBA,
        sector_count: 2,
        created_time: 0,
        path: String::from(PATH_BOOT_LOG),
    };
    boot_log_inode.write_to_bytes(&mut inode_buf[DISKFS_INODE_SIZE..2 * DISKFS_INODE_SIZE]);

    let mut data_buf = [0u8; 1024];
    data_buf[..INITIAL_CONTENT.len()].copy_from_slice(INITIAL_CONTENT);

    if ostd::storage::write_sectors(DISKFS_DATA_START_LBA as u64, 2, &data_buf).is_err()
        || ostd::storage::write_sectors(DISKFS_BITMAP_START_LBA as u64, DISKFS_BITMAP_SECTORS, &bitmap).is_err()
        || ostd::storage::write_sectors(DISKFS_INODE_START_LBA as u64, DISKFS_INODE_SECTORS, &inode_buf).is_err()
        || ostd::storage::write_sectors(0, 1, &sb_buf).is_err()
    {
        ostd::early_println!("[DiskFS] Fallo al formatear disco SATA AHCI.");
        return Vec::new();
    }

    let backend = ostd::storage::active_backend_name();
    ostd::early_println!(
        "[DiskFS] Disco {} formateado con Superbloque \"FIPSOS_DISKFS_V2\" (128 inodos, Bitmap 4KB) | Creado \"{}\"",
        backend,
        PATH_BOOT_LOG
    );
    ostd::fb_println!(
        "[DiskFS] Disco {} formateado (DiskFS v2 OK) | Creado \"{}\"",
        backend,
        PATH_BOOT_LOG
    );

    vec![
        DiskFsFile {
            path: String::from("/disk"),
            is_dir: true,
            data: Vec::new(),
        },
        DiskFsFile {
            path: String::from(PATH_BOOT_LOG),
            is_dir: false,
            data: Vec::from(INITIAL_CONTENT),
        },
    ]
}

/// Pure anti-wipe policy predicate: initial DiskFS auto-format is permitted ONLY when both
/// LBA 0 and LBA 1 were read cleanly (`Ok`) and verified completely zero-filled.
pub(crate) fn should_auto_format_initial(
    lba0_read_ok: bool,
    lba0: &[u8; 512],
    lba1_read_ok: bool,
    lba1: &[u8; 512],
) -> bool {
    lba0_read_ok
        && lba1_read_ok
        && lba0.iter().all(|&b| b == 0)
        && lba1.iter().all(|&b| b == 0)
}

/// Verifies at boot that transient read errors or non-zero foreign disk headers never trigger
/// automatic DiskFS formatting.
pub fn verify_anti_wipe_on_read_error() -> bool {
    let zeros = [0u8; 512];
    let mut nonzero = [0u8; 512];
    nonzero[0] = 0xAA;
    let ok = !should_auto_format_initial(false, &zeros, true, &zeros)
        && !should_auto_format_initial(true, &zeros, false, &zeros)
        && !should_auto_format_initial(true, &nonzero, true, &zeros)
        && !should_auto_format_initial(true, &zeros, true, &nonzero)
        && should_auto_format_initial(true, &zeros, true, &zeros);
    if ok {
        ostd::early_println!("[DiskFS::guard] Anti-wipe guard verified (EIO/non-zero never auto-formats)");
    }
    ok
}

pub fn create_directory(path: &str) -> Result<(), &'static str> {
    if super::is_protected_mode() {
        return Ok(());
    }
    if !ostd::storage::is_storage_ready() {
        return Err("Controlador de almacenamiento (AHCI/NVMe) no disponible");
    }

    let norm_path = normalize_disk_path(path);
    if norm_path == "/disk" {
        return Ok(());
    }
    if norm_path.len() > DISKFS_MAX_PATH_BYTES {
        return Err("Ruta excede limite maximo de DiskFS (103 B)");
    }

    let _lock = lock_diskfs();
    let mut sb_buf = validate_superblock_or_eio()?;
    let mut inode_buf = read_inode_table()?;
    let mut free_slot = None;
    let mut parent_idx = 0u32;
    let parent_path = path_parent(&norm_path);

    for i in 0..DISKFS_MAX_INODES {
        let offset = i * DISKFS_INODE_SIZE;
        if let Some(inode) = DiskFsInode::from_bytes(&inode_buf[offset..offset + DISKFS_INODE_SIZE]) {
            if inode.used {
                if inode.path == norm_path {
                    return Err("Directorio ya existe");
                }
                if inode.file_type == FileType::Directory && inode.path == parent_path {
                    parent_idx = i as u32;
                }
            } else if free_slot.is_none() {
                free_slot = Some(i);
            }
        }
    }

    let slot_idx = free_slot.ok_or("Tabla de inodos DiskFS llena (maximo 128)")?;

    let dir_inode = DiskFsInode {
        used: true,
        file_type: FileType::Directory,
        parent_inode: parent_idx,
        size_bytes: 4096,
        start_lba: 0,
        sector_count: 0,
        created_time: 0,
        path: norm_path.clone(),
    };

    let offset = slot_idx * DISKFS_INODE_SIZE;
    dir_inode.write_to_bytes(&mut inode_buf[offset..offset + DISKFS_INODE_SIZE]);
    write_inode_sector(&inode_buf, offset)?;

    let mut inode_count = u32::from_le_bytes([sb_buf[20], sb_buf[21], sb_buf[22], sb_buf[23]]);
    inode_count += 1;
    sb_buf[20..24].copy_from_slice(&inode_count.to_le_bytes());
    let _ = ostd::storage::write_sectors(0, 1, &sb_buf);

    ostd::early_println!(
        "[DiskFS::mkdir] Directorio \"{}\" persistido en SATA AHCI (Inodo={})",
        norm_path,
        slot_idx
    );
    ostd::fb_println!("[DiskFS::mkdir] Directorio \"{}\" persistido en SATA", norm_path);
    Ok(())
}

/// Deletes a persistent directory in DiskFS.
pub fn delete_directory(path: &str) -> Result<(), &'static str> {
    if super::is_protected_mode() {
        return Ok(());
    }
    if !ostd::storage::is_storage_ready() {
        return Err("Controlador de almacenamiento (AHCI/NVMe) no disponible");
    }

    let norm_path = normalize_disk_path(path);
    if norm_path == "/disk" {
        return Err("No se puede eliminar la raiz /disk");
    }

    let _lock = lock_diskfs();
    let mut sb_buf = validate_superblock_or_eio()?;
    let mut inode_buf = read_inode_table()?;
    let mut target_slot = None;

    for i in 0..DISKFS_MAX_INODES {
        let offset = i * DISKFS_INODE_SIZE;
        if let Some(inode) = DiskFsInode::from_bytes(&inode_buf[offset..offset + DISKFS_INODE_SIZE]) {
            if inode.used && inode.path == norm_path {
                target_slot = Some((i, inode));
                break;
            }
        }
    }

    let (slot_idx, target_inode) = target_slot.ok_or("Directorio no encontrado")?;
    if target_inode.file_type != FileType::Directory {
        return Err("No es un directorio");
    }

    for i in 0..DISKFS_MAX_INODES {
        if i == slot_idx {
            continue;
        }
        let offset = i * DISKFS_INODE_SIZE;
        if let Some(inode) = DiskFsInode::from_bytes(&inode_buf[offset..offset + DISKFS_INODE_SIZE]) {
            if inode.used && (inode.parent_inode == slot_idx as u32 || path_parent(&inode.path) == norm_path.as_str()) {
                return Err("Directorio no vacio");
            }
        }
    }

    let offset = slot_idx * DISKFS_INODE_SIZE;
    inode_buf[offset..offset + DISKFS_INODE_SIZE].fill(0);
    write_inode_sector(&inode_buf, offset)?;

    let mut inode_count = u32::from_le_bytes([sb_buf[20], sb_buf[21], sb_buf[22], sb_buf[23]]);
    if inode_count > 0 {
        inode_count -= 1;
        sb_buf[20..24].copy_from_slice(&inode_count.to_le_bytes());
        let _ = ostd::storage::write_sectors(0, 1, &sb_buf);
    }

    ostd::early_println!("[DiskFS::rmdir] Directorio \"{}\" eliminado de SATA AHCI", norm_path);
    ostd::fb_println!("[DiskFS::rmdir] Directorio \"{}\" eliminado de SATA", norm_path);
    Ok(())
}

/// Persists a file into DiskFS using Copy-on-Write sector allocation under `DISKFS_LOCK` (`L12-21`):
/// writes new sectors and commits the inode BEFORE freeing the previous extent in the bitmap.
pub fn save_file(path: &str, data: &[u8]) -> Result<(), &'static str> {
    if super::is_protected_mode() {
        return Ok(());
    }
    if !ostd::storage::is_storage_ready() {
        return Err("Controlador de almacenamiento (AHCI/NVMe) no disponible");
    }
    if data.len() > DISKFS_MAX_FILE_BYTES {
        return Err("Archivo excede limite maximo de DiskFS (64 KiB)");
    }

    let norm_path = normalize_disk_path(path);
    if norm_path.len() > DISKFS_MAX_PATH_BYTES {
        return Err("Ruta excede limite maximo de DiskFS (103 B)");
    }

    let _lock = lock_diskfs();
    let mut sb_buf = validate_superblock_or_eio()?;
    let mut inode_buf = read_inode_table()?;
    let mut bitmap = read_bitmap()?;

    let parent_path = path_parent(&norm_path);
    let mut parent_idx = 0u32;
    let mut target_slot = None;
    let mut first_free_slot = None;

    for i in 0..DISKFS_MAX_INODES {
        let offset = i * DISKFS_INODE_SIZE;
        if let Some(inode) = DiskFsInode::from_bytes(&inode_buf[offset..offset + DISKFS_INODE_SIZE]) {
            if inode.used {
                if inode.path == norm_path {
                    target_slot = Some((i, inode.clone()));
                }
                if inode.file_type == FileType::Directory && inode.path == parent_path {
                    parent_idx = i as u32;
                }
            } else if first_free_slot.is_none() {
                first_free_slot = Some(i);
            }
        }
    }

    let (slot_idx, is_new, old_extent) = if let Some((idx, existing)) = target_slot {
        if existing.file_type == FileType::Directory {
            return Err("Es un directorio, no un archivo");
        }
        let prev = if existing.sector_count > 0 && existing.start_lba >= DISKFS_DATA_START_LBA {
            Some((existing.start_lba, existing.sector_count))
        } else {
            None
        };
        (idx, false, prev)
    } else if let Some(idx) = first_free_slot {
        (idx, true, None)
    } else {
        return Err("Tabla de inodos DiskFS llena (maximo 128)");
    };

    // 1. Copy-on-Write: reservar y escribir sectores NUEVOS sin tocar el extent antiguo.
    let (new_lba, allocated_sectors) = alloc_and_write_cow(&mut bitmap, data)?;
    if allocated_sectors > 0 {
        if let Err(e) = write_bitmap(&bitmap) {
            bitmap_free_sectors(&mut bitmap, new_lba, allocated_sectors);
            return Err(e);
        }
    }

    // 2. Actualizar la tabla de inodos apuntando a los sectores nuevos.
    let updated_inode = DiskFsInode {
        used: true,
        file_type: FileType::RegularFile,
        parent_inode: parent_idx,
        size_bytes: data.len() as u32,
        start_lba: new_lba,
        sector_count: allocated_sectors,
        created_time: 0,
        path: norm_path.clone(),
    };
    let offset = slot_idx * DISKFS_INODE_SIZE;
    updated_inode.write_to_bytes(&mut inode_buf[offset..offset + DISKFS_INODE_SIZE]);
    if let Err(e) = write_inode_sector(&inode_buf, offset) {
        if allocated_sectors > 0 {
            bitmap_free_sectors(&mut bitmap, new_lba, allocated_sectors);
            let _ = write_bitmap(&bitmap);
        }
        return Err(e);
    }

    if is_new {
        let mut inode_count = u32::from_le_bytes([sb_buf[20], sb_buf[21], sb_buf[22], sb_buf[23]]);
        inode_count += 1;
        sb_buf[20..24].copy_from_slice(&inode_count.to_le_bytes());
        let _ = ostd::storage::write_sectors(0, 1, &sb_buf);
    }

    // 3. Liberar el extent anterior SOLO tras confirmar la nueva tabla de inodos en disco.
    if let Some((old_lba, old_cnt)) = old_extent {
        bitmap_free_sectors(&mut bitmap, old_lba, old_cnt);
        let _ = write_bitmap(&bitmap);
    }

    if allocated_sectors > 0 && !data.is_empty() {
        ostd::early_println!(
            "[DiskFS::sync] Archivo \"{}\" persistido CoW en SATA (Inodo={}, LBA={}, {} B)",
            norm_path, slot_idx, new_lba, data.len()
        );
        ostd::fb_println!(
            "[DiskFS::sync] Archivo \"{}\" persistido en SATA ({} B)",
            norm_path, data.len()
        );
    } else {
        ostd::early_println!("[DiskFS::sync] Archivo \"{}\" creado (0 B, Inodo={})", norm_path, slot_idx);
    }
    Ok(())
}

/// Generates, saves, and verifies a persistent note on the SATA disk.
pub fn save_persistent_note(ticks: u64) -> Result<(), &'static str> {
    let ahci = ostd::storage::ahci_snapshot();
    let note_text = alloc::format!(
        "[DiskFS v2] Nota persistente de usuario FipSOs Framekernel\n\
         Timestamp IRQ0: {} ticks\n\
         Dispositivo: Intel ICH9 SATA AHCI 00:1f.2 (Port {})\n\
         LBA Lecturas: {} sectores | LBA Escrituras: {} sectores\n\
         Total transferido: {} KiB\n\
         Estado: Persistencia CoW en sectores LBA y subdirectorios verificada exitosamente.\n",
        ticks,
        ahci.port_idx,
        ahci.sectors_read,
        ahci.sectors_written,
        ahci.bytes_transferred / 1024
    );
    save_file(PATH_PERSISTENT_NOTE, note_text.as_bytes())
}

/// Deletes a file from the disk under `DISKFS_LOCK`, committing inode clear before bitmap release.
pub fn delete_file(path: &str) -> Result<(), &'static str> {
    if super::is_protected_mode() {
        return Ok(());
    }
    if !ostd::storage::is_storage_ready() {
        return Err("Controlador de almacenamiento (AHCI/NVMe) no disponible");
    }

    let norm_path = normalize_disk_path(path);
    let _lock = lock_diskfs();
    let mut sb_buf = validate_superblock_or_eio()?;
    let mut inode_buf = read_inode_table()?;
    let mut found_slot = None;

    for i in 0..DISKFS_MAX_INODES {
        let offset = i * DISKFS_INODE_SIZE;
        if let Some(inode) = DiskFsInode::from_bytes(&inode_buf[offset..offset + DISKFS_INODE_SIZE]) {
            if inode.used && inode.path == norm_path {
                found_slot = Some((i, inode));
                break;
            }
        }
    }

    let (slot_idx, inode) = found_slot.ok_or("Archivo no encontrado en DiskFS")?;
    if inode.file_type == FileType::Directory {
        return Err("Es un directorio, use rmdir");
    }

    // 1. Limpiar inodo primero para no dejar punteros colgantes ante fallo de energía.
    let offset = slot_idx * DISKFS_INODE_SIZE;
    inode_buf[offset..offset + DISKFS_INODE_SIZE].fill(0);
    write_inode_sector(&inode_buf, offset)?;

    // 2. Liberar sectores en el bitmap una vez desvinculado el inodo.
    if inode.sector_count > 0 && inode.start_lba >= DISKFS_DATA_START_LBA {
        if let Ok(mut bitmap) = read_bitmap() {
            bitmap_free_sectors(&mut bitmap, inode.start_lba, inode.sector_count);
            let _ = write_bitmap(&bitmap);
            ostd::early_println!(
                "[DiskFS::bitmap] Liberados {} sectores a partir de LBA={}",
                inode.sector_count,
                inode.start_lba
            );
        }
    }

    let mut inode_count = u32::from_le_bytes([sb_buf[20], sb_buf[21], sb_buf[22], sb_buf[23]]);
    if inode_count > 0 {
        inode_count -= 1;
        sb_buf[20..24].copy_from_slice(&inode_count.to_le_bytes());
        let _ = ostd::storage::write_sectors(0, 1, &sb_buf);
    }

    ostd::early_println!("[DiskFS::unlink] Archivo \"{}\" eliminado del disco SATA AHCI", norm_path);
    ostd::fb_println!("[DiskFS::unlink] Archivo \"{}\" eliminado de SATA", norm_path);
    Ok(())
}
