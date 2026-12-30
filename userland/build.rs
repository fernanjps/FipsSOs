#![forbid(unsafe_code)]

fn main() {
    let ld = concat!(env!("CARGO_MANIFEST_DIR"), "/linker_user_x86_64.ld");
    println!("cargo:rerun-if-changed={ld}");
    println!("cargo:rustc-link-arg-bin=npu_infer=-T{ld}");
    println!("cargo:rustc-link-arg-bin=npu_infer=--gc-sections");
    println!("cargo:rustc-link-arg-bin=npu_infer=--strip-all");
}
