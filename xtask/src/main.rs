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
    Properties,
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
    /// Test all workspace targets with Rust 1.95.0.
    Msrv,
    /// Check formatting, run Clippy, and test in debug and release modes.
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

fn execute(task: Task) -> io::Result<()> {
    match task {
        Task::Test { release } => run(&mut tests(release)),
        Task::Properties => {
            run(&mut cargo(&[
                "test",
                "--locked",
                "-p",
                "actual-trash",
                "--lib",
                "properties::",
            ]))?;
            run(&mut cargo(&["test", "--locked", "--test", "properties"]))?;
            run(&mut cargo(&[
                "test",
                "--locked",
                "--test",
                "cli",
                "properties::",
            ]))
        }
        Task::Bench => run(&mut cargo(&["bench", "--locked", "--bench", "protocol"])),
        Task::Vectors { output } => vectors(output),
        Task::Fmt => fmt(),
        Task::Clippy => clippy(),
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
}
