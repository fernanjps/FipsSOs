#![forbid(unsafe_code)]

use super::CapabilityVfs;

impl CapabilityVfs {
    /// Despacha comandos `ioctl` exclusivamente contra la tabla de descriptores del proceso activo.
    pub fn ioctl(&mut self, fd: u64, request: u64, arg: u64) -> Result<u64, i64> {
        let node = super::get_process_node(ostd::scheduler::active_slot(), fd).ok_or(-9i64)?;
        if let Some(res) = self.dispatch_host_ioctl(&node, fd, request, arg) {
            return res;
        }
        self.dispatch_media_ioctl(&node, fd, request, arg)
    }
}
