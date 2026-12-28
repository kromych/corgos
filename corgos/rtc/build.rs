use std::process::Command;

fn main() {
    for path in [
        "../../vendor/rtc",
        "../../tools/rtc_sources.py",
        "../../tools/opus_sources.py",
        "native",
        "build.py",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    let out = std::env::var("OUT_DIR").unwrap();
    assert!(Command::new("python3")
        .arg("build.py")
        .status()
        .unwrap()
        .success());
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static=rtc");
}
