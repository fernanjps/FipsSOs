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

pub(super) fn resume_runnable_or_idle(cpu: usize) -> u64 {
    loop {
        if let Some((cr3, ctx)) = crate::scheduler::schedule_next_on_exit(cpu) {
            if try_prepare_iretq_context(cpu, cr3, ctx) {
                return 2;
            }
            continue;
        }
        crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
        crate::scheduler::set_active_slot_on(cpu, crate::scheduler::SLOT_DAEMON);
        if cpu > 0 {
            // SAFETY: Sets AP user exit code to 0 on exit back to `ap_worker_loop`.
            unsafe {
                crate::arch::x86_64::user_ctx::set_user_exit_code(0);
            }
            return 1;
        }
        let (cr3, ctx) = crate::scheduler::wait_for_bsp_runnable_context();
        if try_prepare_iretq_context(cpu, cr3, ctx) {
            return 2;
        }
    }
}
