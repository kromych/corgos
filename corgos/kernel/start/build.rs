fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=../../../build/kernel.lds");
    println!("cargo::rerun-if-changed=src/arch/x86_64/trap.S");
    println!("cargo::rerun-if-changed=src/arch/aarch64/vectors.S");
}
