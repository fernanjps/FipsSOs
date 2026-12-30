#![forbid(unsafe_code)]

fn main() {
    let ld = concat!(env!("CARGO_MANIFEST_DIR"), "/linker_x86_64.ld");
    println!("cargo:rerun-if-changed={ld}");
    println!("cargo:rustc-link-arg-bin=fipsos-kernel=-T{ld}");
}
