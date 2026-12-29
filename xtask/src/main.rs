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
    /// Run only the property tests.
    Properties {
        /// Use the release profile.
        #[arg(long)]
        release: bool,
        /// Override PROPTEST_CASES (default 64, or 16 for signing properties).
        #[arg(long)]
        iterations: Option<usize>,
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
    /// Measure workspace line and region coverage with `cargo-llvm-cov`.
    Cov {
        /// Generate an HTML report under `target/llvm-cov/html/`.
        #[arg(long, conflicts_with = "lcov")]
        html: bool,
        /// Write an LCOV report to the given path.
        #[arg(long, value_name = "PATH")]
        lcov: Option<PathBuf>,
    },
    /// Check formatting, Clippy, docs, weekly-fuzz tests, debug/release tests, live provisioning and QA.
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

// Only cargo-fuzz should execute the libFuzzer binaries.
fn workspace(args: &[&str]) -> Command {
    let mut command = cargo(args);
    command.args(["--locked", "--workspace", "--exclude", "actual-trash-fuzz"]);
    command
}

fn tests(release: bool) -> Command {
    let mut command = workspace(&["test"]);
    if release {
        command.arg("--release");
    }
    command
}

fn property_command(extra: &[&str], release: bool, iterations: Option<usize>) -> Command {
    let mut command = tests(release);
    command.args(extra);
    if let Some(n) = iterations {
        command.env("PROPTEST_CASES", n.to_string());
    }
    command
}

fn vectors(output: Option<PathBuf>) -> io::Result<()> {
    let mut command = Command::new("python3");
    command.args(["-B", "vectors/generate.py"]);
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
    let mut command = cargo(&["clippy", "--locked", "--workspace", "--all-targets"]);
    if cfg!(windows) {
        command.args(["--exclude", "actual-trash-fuzz"]);
    }
    run(command.args(["--", "-D", "warnings"]))
}

fn weekly_fuzz_tests() -> Command {
    let mut command = Command::new("python3");
    command.args(["-B", ".github/test_weekly_fuzz.py"]);
    command
}

fn cov_command(html: bool, lcov: Option<&Path>) -> Command {
    let mut command = workspace(&["llvm-cov"]);
    if html {
        command.arg("--html");
    } else if let Some(path) = lcov {
        command.args(["--lcov", "--output-path"]).arg(path);
    }
    command
}

fn doc() -> io::Result<()> {
    run(workspace(&["doc"])
        .args([
            "--features",
            "actual-trash-client/sync,actual-trash-client/store",
            "--lib",
            "--no-deps",
        ])
        .env("RUSTDOCFLAGS", "-D warnings"))
}

fn execute(task: Task) -> io::Result<()> {
    match task {
        Task::Test { release } => run(&mut tests(release)),
        Task::Properties {
            release,
            iterations,
        } => {
            for extra in [["--lib", "properties::"], ["--test", "properties"]] {
                run(&mut property_command(&extra, release, iterations))?;
            }
            Ok(())
        }
        Task::Bench => run(&mut cargo(&["bench", "--locked", "--bench", "protocol"])),
        Task::Vectors { output } => vectors(output),
        Task::Fmt => fmt(),
        Task::Clippy => clippy(),
        Task::Doc => doc(),
        Task::Msrv => run(workspace(&["+1.95.0", "test"]).arg("--all-targets")),
        Task::Cov { html, lcov } => run(&mut cov_command(html, lcov.as_deref())),
        Task::Ci => {
            fmt()?;
            clippy()?;
            doc()?;
            run(&mut weekly_fuzz_tests())?;
            run(tests(false).env("RAYON_NUM_THREADS", "1"))?;
            run(tests(true).env("RAYON_NUM_THREADS", "4"))?;
            run(Command::new("python3").args(["-B", "cli/tests/live.py"]))?;
            #[cfg(unix)]
            run(Command::new("python3").args(["-B", "qa/test.py"]))?;
            Ok(())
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
        assert!(tests(true).get_args().eq([
            "test",
            "--locked",
            "--workspace",
            "--exclude",
            "actual-trash-fuzz",
            "--release"
        ]));
    }

    #[test]
    fn property_command_flags() {
        let cmd = property_command(&["--test", "properties"], true, Some(128));
        assert!(cmd.get_args().eq([
            "test",
            "--locked",
            "--workspace",
            "--exclude",
            "actual-trash-fuzz",
            "--release",
            "--test",
            "properties"
        ]));
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.contains(&(
            std::ffi::OsStr::new("PROPTEST_CASES"),
            Some(std::ffi::OsStr::new("128"))
        )));
    }

    #[test]
    fn weekly_fuzz_test_command() {
        assert_eq!(weekly_fuzz_tests().get_program(), "python3");
        assert!(
            weekly_fuzz_tests()
                .get_args()
                .eq(["-B", ".github/test_weekly_fuzz.py"])
        );
    }

    #[test]
    fn cov_command_flags() {
        assert!(cov_command(false, None).get_args().eq([
            "llvm-cov",
            "--locked",
            "--workspace",
            "--exclude",
            "actual-trash-fuzz"
        ]));
        assert!(cov_command(true, None).get_args().eq([
            "llvm-cov",
            "--locked",
            "--workspace",
            "--exclude",
            "actual-trash-fuzz",
            "--html"
        ]));
        assert!(
            cov_command(false, Some(Path::new("lcov.info")))
                .get_args()
                .eq([
                    "llvm-cov",
                    "--locked",
                    "--workspace",
                    "--exclude",
                    "actual-trash-fuzz",
                    "--lcov",
                    "--output-path",
                    "lcov.info",
                ])
        );
    }
}
