#![forbid(unsafe_code)]

#[path = "../../tests/support/fail_read_after.rs"]
mod fail_read_after;
pub use fail_read_after::FailReadAfter;
#[path = "../../tests/support/scheduled.rs"]
mod scheduled;
pub use scheduled::Scheduled;
#[path = "../../tests/support/signers.rs"]
mod signers;
pub use signers::expected_signers;

pub fn run<F: Fn(&[u8]) + std::panic::RefUnwindSafe>(setup: impl FnOnce() -> F, _warmup: &[u8]) {
    #[cfg(fuzzing)]
    {
        // Avoid forking a multithreaded process, and warm up before measuring coverage.
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .use_current_thread()
            .build_global()
            .unwrap();
        let check = setup();
        check(_warmup);
        afl::fuzz!(|input: &[u8]| {
            check(input);
        });
    }
    #[cfg(not(fuzzing))]
    {
        use std::io::{self, Read};

        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).unwrap();
        setup()(&input);
    }
}

pub fn replay(target: &str, check: impl Fn(&[u8])) {
    let mut entries = std::fs::read_dir(format!("corpus/{target}"))
        .unwrap()
        .peekable();
    assert!(entries.peek().is_some(), "empty corpus for {target}");
    for entry in entries {
        let path = entry.unwrap().path();
        eprintln!("Replaying {}", path.display());
        check(&std::fs::read(path).unwrap());
    }
}
