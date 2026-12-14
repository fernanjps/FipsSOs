.section .text

.global __fipsos_syscall_entry
__fipsos_syscall_entry:
    /* Swap User GS with Kernel GS (IA32_KERNEL_GS_BASE -> CpuLocal) */
    swapgs
    cld

    /* Save Ring 3 user RSP to CpuLocal.user_rsp_scratch (gs:[0x08])
       and load Ring 0 kernel stack from CpuLocal.kernel_syscall_rsp (gs:[0x00]) */
    mov gs:[0x08], rsp
    mov rsp, gs:[0x00]

    /* Construct TrapFrame (16 * 8 = 128 bytes) on the kernel stack */
    push qword ptr gs:[0x08] /* user_rsp */
    push r11                 /* user_rflags */
    push rcx                 /* user_rip */
    push r15
    push r14
    push r13
    push r12
    push rbp
    push rbx
    push r9                  /* arg5 */
    push r8                  /* arg4 */
    push r10                 /* arg3 */
    push rdx                 /* arg2 */
    push rsi                 /* arg1 */
    push rdi                 /* arg0 */
    push rax                 /* syscall_num */

    /* Ensure Kernel Data Segment selectors are active in Ring 0 */
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* Enable interrupts during Ring 0 syscall handling on the kernel stack */
    sti

    /* Pass &mut TrapFrame in RDI to Rust dispatcher */
    mov rdi, rsp
    call __ostd_syscall_dispatch

    /* Disable interrupts before branching on return path or restoring Ring 3 frame */
    cli

    /* 1 = exit to kernel caller (__fipsos_usermode_exit),
       2 = iretq context switch to CpuLocal.next_ctx_ptr (gs:[0x28]),
       0 = fast sysretq return to Ring 3 */
    cmp rax, 1
    je __fipsos_usermode_exit
    cmp rax, 2
    je __fipsos_iretq_cpu_context

    /* Validate canonical lower-half user RIP ((rcx >> 47) == 0) before sysretq */
    mov rcx, [rsp + 104]
    shr rcx, 47
    jnz .Lsysret_bad_rip

    mov rcx, [rsp + 120]
    shr rcx, 47
    jnz .Lsysret_bad_rip
    /* Sanitize user RFLAGS (preserve safe user flags, force IF=1 and bit 1, clear IOPL/NT/VM) */
    mov r11, [rsp + 112]
    and r11, 0x00240cd5
    or  r11, 0x202
    mov [rsp + 112], r11

    /* Restore TrapFrame and return to Ring 3 via swapgs + sysretq */
    mov ax, 0x1b
    mov ds, ax
    mov es, ax

    pop rax
    pop rdi
    pop rsi
    pop rdx
    pop r10
    pop r8
    pop r9
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    pop r15
    pop rcx
    pop r11
    pop rsp

    swapgs
    sysretq

.Lsysret_bad_rip:
    mov rdi, rsp
    and rsp, -16
    sti
    call __ostd_invalid_sysret

.global __fipsos_iretq_cpu_context
__fipsos_iretq_cpu_context:
    cli
    mov rsp, gs:[0x00]
    mov rdi, gs:[0x28]
    jmp __fipsos_restore_user_ctx_common

.global __fipsos_enter_ap_ring3
__fipsos_enter_ap_ring3:
    /* rdi = *const UserCpuContext */
    pushfq                     /* caller IF, restored on the saved kernel stack */
    cli
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov gs:[0x10], rsp
    mov rsp, gs:[0x00]
    jmp __fipsos_restore_user_ctx_common

/* rdi points to the aligned context. Only the no-XSAVE CPU profile takes the legacy path. */
.global __fipsos_save_fpu
__fipsos_save_fpu:
    cmp dword ptr [rip + __FIPSOS_FPU_READY], 0
    je .Lsave_fpu_skip
    mov eax, dword ptr [rip + __FIPSOS_XCR0_LO]
    test eax, eax
    jz .Lsave_legacy
    xor edx, edx
    xsave64 [rdi]
    ret
.Lsave_legacy:
    fxsave64 [rdi]
.Lsave_fpu_skip:
    ret

.global __fipsos_restore_fpu
__fipsos_restore_fpu:
    cmp dword ptr [rip + __FIPSOS_FPU_READY], 0
    je .Lrestore_fpu_skip
    mov eax, dword ptr [rip + __FIPSOS_XCR0_LO]
    test eax, eax
    jz .Lrestore_legacy
    xor edx, edx
    xrstor64 [rdi]
    ret
.Lrestore_legacy:
    fxrstor64 [rdi]
.Lrestore_fpu_skip:
    ret

__fipsos_restore_user_ctx_common:
    /* rdi = *const UserCpuContext (64-byte aligned, XSAVE64 at +0, IrqTrapFrame at +832) */
    call __fipsos_restore_fpu

    mov ax, 0x1b
    mov ds, ax
    mov es, ax

    /* Build iretq frame from UserCpuContext.tf (offset 832) */
    push 0x1b                   /* SS = 0x18 | RPL 3 */
    push qword ptr [rdi + 976]  /* tf.rsp */
    mov rax, [rdi + 968]        /* tf.rflags */
    and rax, 0x00240cd5         /* Sanitize IOPL/NT/VM/reserved flags */
    or  rax, 0x202              /* Ensure IF=1 and reserved bit 1 */
    push rax
    push 0x23                   /* CS = 0x20 | RPL 3 */
    push qword ptr [rdi + 952]  /* tf.rip */

    mov rax, [rdi + 832]
    mov rcx, [rdi + 840]
    mov rdx, [rdi + 848]
    mov rsi, [rdi + 856]
    mov r8,  [rdi + 872]
    mov r9,  [rdi + 880]
    mov r10, [rdi + 888]
    mov r11, [rdi + 896]
    mov rbx, [rdi + 904]
    mov rbp, [rdi + 912]
    mov r12, [rdi + 920]
    mov r13, [rdi + 928]
    mov r14, [rdi + 936]
    mov r15, [rdi + 944]
    mov rdi, [rdi + 864]        /* Restore RDI last */

    swapgs
    iretq

.global __fipsos_enter_ring3
__fipsos_enter_ring3:
    /* rdi = user_rip, rsi = user_rsp */
    pushfq                     /* caller IF, restored on the saved kernel stack */
    cli
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    /* Save kernel RSP in CpuLocal.saved_kernel_rsp (gs:[0x10]) */
    mov gs:[0x10], rsp

    /* Reset hardware x87/SSE/AVX registers to a clean state before entering Ring 3 (L0-16) */
    push rdi
    push rsi
    mov rbp, rsp
    and rsp, -16
    call __fipsos_reset_fpu
    mov rsp, rbp
    pop rsi
    pop rdi

    mov ax, 0x1b
    mov ds, ax
    mov es, ax

    /* Build iretq frame for Ring 3 transition */
    push 0x1b          /* SS = USER_DATA_SELECTOR (0x18 | RPL 3) */
    push rsi           /* RSP = user_rsp */
    push 0x202         /* RFLAGS (bit 9 IF = 1 interrupts enabled, bit 1 reserved = 1) */
    push 0x23          /* CS = USER_CODE_SELECTOR (0x20 | RPL 3) */
    push rdi           /* RIP = user_rip */

    xor rax, rax
    xor rbx, rbx
    xor rcx, rcx
    xor rdx, rdx
    xor rsi, rsi
    xor rdi, rdi
    xor rbp, rbp
    xor r8, r8
    xor r9, r9
    xor r10, r10
    xor r11, r11
    xor r12, r12
    xor r13, r13
    xor r14, r14
    xor r15, r15

    /* Swap Kernel GS into IA32_KERNEL_GS_BASE before entering Ring 3 */
    swapgs
    iretq

.global __fipsos_usermode_exit
__fipsos_usermode_exit:
    /* Note: swapgs was already executed at __fipsos_syscall_entry, so GS points to CpuLocal */
    cli
    mov ax, 0x10
    mov ds, ax
    mov es, ax

    mov rsp, gs:[0x10]
    mov rax, gs:[0x18]

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    popfq
    ret

.global __fipsos_resume_from_fault
__fipsos_resume_from_fault:
    /* RDI = const TrapFrame* */
    cli
    mov ax, 0x1b
    mov ds, ax
    mov es, ax

    /* Build iretq stack frame */
    push 0x1b                   /* SS = 0x18 | RPL 3 */
    push qword ptr [rdi + 120]  /* user_rsp */
    mov rax, [rdi + 112]        /* user_rflags */
    and rax, 0x00240cd5
    or  rax, 0x202
    push rax
    push 0x23                   /* CS = 0x20 | RPL 3 */
    push qword ptr [rdi + 104]  /* user_rip */

    /* Restore GPRs from TrapFrame */
    mov rax, [rdi + 0]
    mov rsi, [rdi + 16]
    mov rdx, [rdi + 24]
    mov r10, [rdi + 32]
    mov r8,  [rdi + 40]
    mov r9,  [rdi + 48]
    mov rbx, [rdi + 56]
    mov rbp, [rdi + 64]
    mov r12, [rdi + 72]
    mov r13, [rdi + 80]
    mov r14, [rdi + 88]
    mov r15, [rdi + 96]
    xor ecx, ecx                /* Prevent kernel pointer leak in RCX/R11 */
    xor r11d, r11d
    mov rdi, [rdi + 8]          /* restore rdi last */

    /* Swap kernel GS out so user GS is active */
    swapgs
    iretq
