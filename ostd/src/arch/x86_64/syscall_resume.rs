use super::*;

pub(super) fn signal_num_from_fault_code(code: i32) -> i32 {
    let sig = if code < 0 {
        -code
    } else if code > 128 {
        code - 128
    } else if code > 0 {
        code
    } else {
        11 // SIGSEGV
    };
    (sig & 0x7f).max(1)
}

pub(super) fn destroy_vm_space_after_exit(vm: crate::mm::VmSpaceToken) {
    for _ in 0..64 {
        if crate::mm::destroy_process_vm_space_token(vm).is_ok()
            || crate::scheduler::is_vm_space_referenced(vm)
        {
            return;
        }
        core::hint::spin_loop();
    }
}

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
