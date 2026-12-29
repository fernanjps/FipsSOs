#![forbid(unsafe_code)]

/// Empty transfers never dereference a pointer. The upper limit is exclusive.
pub(super) fn check_range(user_vaddr: u64, len: usize, low: u64, high: u64) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    let end = user_vaddr
        .checked_add(len as u64)
        .ok_or("Overflow en rango de direccion de usuario")?;
    if user_vaddr < low || end > high {
        return Err("Direccion fuera del espacio Lower-Half de usuario");
    }
    Ok(())
}
