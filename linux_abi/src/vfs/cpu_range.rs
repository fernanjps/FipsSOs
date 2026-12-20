#![forbid(unsafe_code)]

pub(super) fn online_list() -> alloc::string::String {
    match ostd::scheduler::online_cpu_count() {
        0 | 1 => alloc::string::String::from("0\n"),
        n => alloc::format!("0-{}\n", n - 1),
    }
}
