use super::*;

pub(super) fn resume_runnable_or_idle(cpu: usize) -> u64 {
    if let Some((cr3, ctx)) = crate::scheduler::schedule_next_on_exit(cpu) {
        return prepare_iretq_context(cpu, cr3, ctx);
    }
    if cpu > 0 {
        crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
        crate::scheduler::set_active_slot_on(cpu, crate::scheduler::SLOT_DAEMON);
        unsafe {
            (*current_cpu_local_ptr()).user_exit_code = 0;
        }
        return 1;
    }
    let (cr3, ctx) = crate::scheduler::wait_for_bsp_runnable_context();
    prepare_iretq_context(cpu, cr3, ctx)
}
