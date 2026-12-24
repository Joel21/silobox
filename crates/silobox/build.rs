//! The Host Compute Service is loaded on first use, so that `silobox doctor` still starts,
//! and can say what is missing, on a Windows without it.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for library in ["vmcompute.dll", "computecore.dll", "computenetwork.dll"] {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{library}");
        }
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
    }
}
