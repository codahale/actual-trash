//! Local development task runner for Actual Trash (`cargo xtask`).
#![forbid(unsafe_code)]

use std::{
    env, io,
    path::{self, Path, PathBuf},
    process::{self, Command},
};

use clap::Parser;

#[derive(Parser)]
#[command(bin_name = "cargo xtask", about = "Development tasks for Actual Trash")]
enum Task {
    /// Run workspace tests.
    Test {
        /// Use the release profile.
        #[arg(long)]
        release: bool,
    },
    /// Run only the property and fuzz tests.
    Properties {
        /// Use the release profile.
        #[arg(long)]
        release: bool,
        /// Override PROPTEST_CASES and BOLERO_RANDOM_ITERATIONS (default 64, or 16 for signing properties).
        #[arg(long)]
        iterations: Option<usize>,
        /// Replay a specific BOLERO_RANDOM_SEED for Bolero fuzz targets.
        #[arg(long)]
        seed: Option<u64>,
        /// Run only the short_inputs Bolero generator reachability tests.
        #[arg(long)]
        short_inputs: bool,
    },
    /// Run the protocol benchmarks.
    Bench,
    /// Check the reference vectors with Python and OpenSSL.
    Vectors {
        /// Write generated fixtures to a new directory instead.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check workspace formatting.
    Fmt,
    /// Lint all workspace targets with warnings denied.
    Clippy,
    /// Build library API docs with warnings denied.
    Doc,
    /// Test all workspace targets with Rust 1.95.0.
    Msrv,
    /// Check formatting, run Clippy, check docs, and test in debug and release modes.
    Ci,
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn run(command: &mut Command) -> io::Result<()> {
    eprintln!("$ {command:?}");
    let status = command.current_dir(root()).status()?;
    if !status.success() {
        process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

fn cargo(args: &[&str]) -> Command {
    let mut command = Command::new("cargo");
    command.args(args);
    command
}

fn tests(release: bool) -> Command {
    let mut command = cargo(&["test", "--locked", "--workspace"]);
    if release {
        command.arg("--release");
    }
    command
}

fn property_command(
    extra: &[&str],
    release: bool,
    iterations: Option<usize>,
    seed: Option<u64>,
) -> Command {
    let mut command = cargo(&["test", "--locked"]);
    if release {
        command.arg("--release");
    }
    command.args(extra);
    if let Some(n) = iterations {
        let count = n.to_string();
        command.env("PROPTEST_CASES", &count);
        command.env("BOLERO_RANDOM_ITERATIONS", count);
    }
    if let Some(s) = seed {
        command.env("BOLERO_RANDOM_SEED", s.to_string());
    }
    command
}

fn vectors(output: Option<PathBuf>) -> io::Result<()> {
    let mut command = Command::new("python3");
    command.arg("vectors/generate.py");
    if let Some(dir) = output {
        command.arg("--output").arg(path::absolute(dir)?);
    }
    // On macOS, Python can find the system libcrypto even with Homebrew first on PATH.
    if cfg!(target_os = "macos")
        && env::var_os("OPENSSL").is_none()
        && env::var_os("LIBCRYPTO").is_none()
        && let Ok(brew) = Command::new("brew")
            .args(["--prefix", "openssl@4"])
            .output()
        && brew.status.success()
    {
        let prefix = PathBuf::from(String::from_utf8_lossy(&brew.stdout).trim());
        let openssl = prefix.join("bin/openssl");
        let libcrypto = prefix.join("lib/libcrypto.dylib");
        if openssl.is_file() && libcrypto.is_file() {
            command.env("OPENSSL", openssl).env("LIBCRYPTO", libcrypto);
        }
    }
    run(&mut command)
}

fn fmt() -> io::Result<()> {
    run(&mut cargo(&["fmt", "--all", "--check"]))
}

fn clippy() -> io::Result<()> {
    run(&mut cargo(&[
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ]))
}

fn doc() -> io::Result<()> {
    run(
        cargo(&["doc", "--locked", "-p", "actual-trash", "--no-deps"])
            .env("RUSTDOCFLAGS", "-D warnings"),
    )
}

fn execute(task: Task) -> io::Result<()> {
    match task {
        Task::Test { release } => run(&mut tests(release)),
        Task::Properties {
            release,
            iterations,
            seed,
            short_inputs,
        } => {
            if short_inputs {
                return run(&mut property_command(
                    &["--workspace", "short_inputs"],
                    release,
                    iterations,
                    seed,
                ));
            }
            for extra in [
                &["-p", "actual-trash", "--lib", "properties::"][..],
                &["--test", "properties"][..],
                &[
                    "-p",
                    "actual-trash-cli",
                    "--bin",
                    "actual-trash",
                    "properties::",
                ][..],
                &["--test", "cli", "properties::"][..],
            ] {
                run(&mut property_command(extra, release, iterations, seed))?;
            }
            Ok(())
        }
        Task::Bench => run(&mut cargo(&["bench", "--locked", "--bench", "protocol"])),
        Task::Vectors { output } => vectors(output),
        Task::Fmt => fmt(),
        Task::Clippy => clippy(),
        Task::Doc => doc(),
        Task::Msrv => run(&mut cargo(&[
            "+1.95.0",
            "test",
            "--locked",
            "--workspace",
            "--all-targets",
        ])),
        Task::Ci => {
            fmt()?;
            clippy()?;
            doc()?;
            run(tests(false).env("RAYON_NUM_THREADS", "1"))?;
            run(tests(true).env("RAYON_NUM_THREADS", "4"))
        }
    }
}

fn main() {
    if let Err(error) = execute(Task::parse()) {
        eprintln!("xtask: {error}");
        process::exit(1);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn release_tests() {
        assert!(
            tests(true)
                .get_args()
                .eq(["test", "--locked", "--workspace", "--release"])
        );
    }

    #[test]
    fn property_command_flags() {
        let cmd = property_command(&["--test", "properties"], true, Some(128), Some(42));
        assert!(
            cmd.get_args()
                .eq(["test", "--locked", "--release", "--test", "properties"])
        );
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.contains(&(
            std::ffi::OsStr::new("PROPTEST_CASES"),
            Some(std::ffi::OsStr::new("128"))
        )));
        assert!(envs.contains(&(
            std::ffi::OsStr::new("BOLERO_RANDOM_ITERATIONS"),
            Some(std::ffi::OsStr::new("128"))
        )));
        assert!(envs.contains(&(
            std::ffi::OsStr::new("BOLERO_RANDOM_SEED"),
            Some(std::ffi::OsStr::new("42"))
        )));
    }
}
