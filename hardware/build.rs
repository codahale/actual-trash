#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if cfg!(feature = "secure-enclave") && std::env::var("CARGO_CFG_TARGET_OS").unwrap() == "macos"
    {
        // cryptokit-rs only searches the full Xcode installation. Also support
        // the standalone Command Line Tools selected by xcrun.
        println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
        let swift = std::process::Command::new("xcrun")
            .args(["--find", "swiftc"])
            .output()
            .expect("locate Swift compiler");
        assert!(
            swift.status.success(),
            "Secure Enclave support requires Swift"
        );
        let compiler = String::from_utf8(swift.stdout).unwrap();
        let root = std::path::Path::new(compiler.trim())
            .ancestors()
            .nth(2)
            .unwrap();
        println!(
            "cargo:rustc-link-search=native={}/lib/swift/macosx",
            root.display()
        );
    }
}
