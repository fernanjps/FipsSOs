pub mod serial {
    use core::fmt;

    pub mod perf {
    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct PerfSnapshot {
        pub syscalls: u64,
        pub context_switches: u64,
        pub page_faults: u64,
        pub cow_faults: u64,
        pub tlb_shootdowns: u64,
        pub irq_total: u64,
        pub block_cache_hits: u64,
        pub block_cache_misses: u64,
        pub page_cache_hits: u64,
        pub page_cache_misses: u64,
        pub tsc_cycles: u64,
        pub hpet_ns: u64,
        pub pmu_version: u32,
        pub pmu_fixed_ctrs: u32,
        pub pmu_inst_retired: u64,
        pub pmu_cpu_cycles: u64,
    }

    pub fn snapshot(_page_cache_hits: u64, _page_cache_misses: u64) -> PerfSnapshot {
        PerfSnapshot::default()
    }

    pub fn per_cpu_counts() -> [(u64, u64, u64, u64); 16] {
        [(0, 0, 0, 0); 16]
    }

    pub fn pmu_caps() -> (u32, u32, u32) {
        (0, 0, 0)
    }
}

pub fn init() {}

    #[doc(hidden)]
    pub fn _print(_args: fmt::Arguments<'_>) {}
}

pub mod syscall {
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct TrapFrame {
        pub rax: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rdx: u64,
        pub r10: u64,
        pub r8: u64,
        pub r9: u64,
        pub user_rip: u64,
        pub user_rsp: u64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SyscallAction {
        Continue(u64),
        ExitUser(i32),
    }

    pub type SyscallDispatcherFn = fn(&mut TrapFrame) -> SyscallAction;

    pub fn register_dispatcher(_dispatcher: SyscallDispatcherFn) {}
    pub fn read_user_bytes(_user_vaddr: u64, _dst: &mut [u8]) -> Result<(), &'static str> {
        Err("Not implemented on aarch64 stub")
    }
    pub fn write_user_bytes(_user_vaddr: u64, _src: &[u8]) -> Result<(), &'static str> {
        Err("Not implemented on aarch64 stub")
    }
    pub fn enter_ring3_at(_entry_rip: u64) -> Result<i32, &'static str> {
        Ok(0)
    }
}

pub mod topology {
    #[derive(Debug, Clone, Copy)]
    pub struct CpuTopology {
        pub logical_cores: u32,
        pub sse4_2: bool,
        pub avx: bool,
        pub avx2: bool,
        pub avx512f: bool,
    }

    impl CpuTopology {
        pub fn vendor(&self) -> &str {
            "ARM64"
        }

        pub fn brand(&self) -> &str {
            "Generic AArch64 Processor"
        }
    }

    pub fn detect() -> CpuTopology {
        CpuTopology {
            logical_cores: 1,
            sse4_2: false,
            avx: false,
            avx2: false,
            avx512f: false,
        }
    }
}

pub mod perf {
    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub struct PerfSnapshot {
        pub syscalls: u64,
        pub context_switches: u64,
        pub page_faults: u64,
        pub cow_faults: u64,
        pub tlb_shootdowns: u64,
        pub irq_total: u64,
        pub block_cache_hits: u64,
        pub block_cache_misses: u64,
        pub page_cache_hits: u64,
        pub page_cache_misses: u64,
        pub tsc_cycles: u64,
        pub hpet_ns: u64,
        pub pmu_version: u32,
        pub pmu_fixed_ctrs: u32,
        pub pmu_inst_retired: u64,
        pub pmu_cpu_cycles: u64,
    }

    pub fn snapshot(_page_cache_hits: u64, _page_cache_misses: u64) -> PerfSnapshot {
        PerfSnapshot::default()
    }

    pub fn per_cpu_counts() -> [(u64, u64, u64, u64); 16] {
        [(0, 0, 0, 0); 16]
    }

    pub fn pmu_caps() -> (u32, u32, u32) {
        (0, 0, 0)
    }
}

pub fn init() {}

pub mod entropy {
    pub fn init() {}
    pub fn fill_bytes(_dst: &mut [u8]) -> Result<(), ()> {
        Err(())
    }
    pub fn entropy_source_name() -> &'static str {
        "AARCH64_STUB"
    }
    pub fn hw_rng_available() -> bool {
        false
    }
}

/// Disables interrupts and halts the aarch64 processor in an infinite loop.
pub fn halt_loop() -> ! {
    loop {
        // SAFETY: `wfe` puts the ARM64 core into low-power wait state.
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack));
        }
    }
}
