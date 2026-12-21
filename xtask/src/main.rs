#![forbid(unsafe_code)]

use std::{
    env,
    fs::{self, File},
    io,
    num::NonZeroU32,
    path::{self, Path, PathBuf},
    process::{self, Command},
};

use clap::{Parser, Subcommand};

const FUZZ: &str = "fuzz/Cargo.toml";

#[derive(Parser)]
#[command(bin_name = "cargo xtask", about = "Development tasks for Actual Trash")]
enum Task {
    /// Run workspace tests and replay the fuzz corpus.
    Test {
        /// Use the release profile for both workspaces.
        #[arg(long)]
        release: bool,
    },
    /// Run only the property tests.
    Properties,
    /// Run the protocol benchmarks.
    Bench,
    /// Replay inputs or run AFL.
    #[command(subcommand)]
    Fuzz(Fuzz),
    /// Check the reference vectors with Python and OpenSSL.
    Vectors {
        /// Write generated fixtures to a new directory instead.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check formatting in both workspaces.
    Fmt,
    /// Lint all targets in both workspaces with warnings denied.
    Clippy,
    /// Test all workspace targets with Rust 1.95.0.
    Msrv,
    /// Run formatting, Clippy, debug and release tests, and corpus replay.
    Ci,
}

#[derive(Subcommand)]
enum Fuzz {
    /// List available targets.
    List,
    /// Replay committed inputs for one target or all targets.
    Replay {
        #[arg(value_parser = target)]
        target: Option<String>,
    },
    /// Build a target and run AFL against its corpus.
    Run {
        #[arg(value_parser = target)]
        target: String,
        /// Fuzzing duration in seconds.
        #[arg(long, default_value = "300")]
        seconds: NonZeroU32,
        /// New directory for AFL results (default: a fresh directory under fuzz/out).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Pass one file to the uninstrumented target on stdin.
    Check {
        #[arg(value_parser = target)]
        target: String,
        file: PathBuf,
    },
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

fn replay(release: bool, target: Option<&str>) -> Command {
    let mut command = cargo(&["test", "--locked", "--manifest-path", FUZZ]);
    if release {
        command.arg("--release");
    }
    if let Some(name) = target {
        command.args(["--bin", name]);
    }
    command
}

fn targets() -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(root().join("fuzz/src/bin"))? {
        let entry = entry?;
        if let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.strip_suffix(".rs"))
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn target(name: &str) -> Result<String, String> {
    targets()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|s| s == name)
        .ok_or_else(|| format!("unknown target '{name}', see cargo xtask fuzz list"))
}

fn output_dir(name: &str, output: Option<PathBuf>) -> io::Result<PathBuf> {
    if let Some(dir) = output {
        let dir = path::absolute(dir)?;
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&dir)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
        return Ok(dir);
    }
    let parent = root().join("fuzz/out");
    fs::create_dir_all(&parent)?;
    Ok(tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(parent)?
        .keep())
}

fn fuzz(task: Fuzz) -> io::Result<()> {
    match task {
        Fuzz::List => {
            for name in targets()? {
                println!("{name}");
            }
            Ok(())
        }
        Fuzz::Replay { target } => run(&mut replay(false, target.as_deref())),
        Fuzz::Check { target, file } => {
            let input = File::open(&file)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?;
            let mut command =
                cargo(&["run", "--locked", "--manifest-path", FUZZ, "--bin", &target]);
            run(command.stdin(input))
        }
        Fuzz::Run {
            target,
            seconds,
            output,
        } => {
            run(cargo(&["afl", "build", "--release", "--locked"])
                .args(["--manifest-path", FUZZ, "--target-dir", "fuzz/target"])
                .args(["--bin", &target]))?;
            let dir = output_dir(&target, output)?;
            run(cargo(&["afl", "fuzz", "-i"])
                .arg(format!("fuzz/corpus/{target}"))
                .arg("-o")
                .arg(dir)
                .args(["-t", "1000", "-V", &seconds.to_string(), "--"])
                .arg(format!(
                    "fuzz/target/release/{target}{}",
                    env::consts::EXE_SUFFIX
                ))
                .env("AFL_FUZZER_LOOPCOUNT", "1"))
        }
    }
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
    run(&mut cargo(&["fmt", "--all", "--check"]))?;
    run(&mut cargo(&[
        "fmt",
        "--manifest-path",
        FUZZ,
        "--all",
        "--check",
    ]))
}

fn clippy() -> io::Result<()> {
    for scope in [&["--workspace"][..], &["--manifest-path", FUZZ]] {
        run(cargo(&["clippy", "--locked"]).args(scope).args([
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]))?;
    }
    Ok(())
}

fn execute(task: Task) -> io::Result<()> {
    match task {
        Task::Test { release } => {
            run(&mut tests(release))?;
            run(&mut replay(release, None))
        }
        Task::Properties => run(&mut cargo(&["test", "--locked", "--test", "properties"])),
        Task::Bench => run(&mut cargo(&["bench", "--locked", "--bench", "protocol"])),
        Task::Fuzz(task) => fuzz(task),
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
            run(tests(true).env("RAYON_NUM_THREADS", "4"))?;
            run(&mut replay(false, None))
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
    fn fuzz_arguments() {
        let args = ["xtask", "fuzz", "run", "message_bytes"];
        let Task::Fuzz(Fuzz::Run {
            seconds, output, ..
        }) = Task::try_parse_from(args).unwrap()
        else {
            panic!();
        };
        assert_eq!(seconds.get(), 300);
        assert_eq!(output, None);
        assert!(Task::try_parse_from(args.into_iter().chain(["--seconds", "0"])).is_err());
        assert!(Task::try_parse_from(["xtask", "fuzz", "replay", "../message_bytes"]).is_err());
    }

    #[test]
    fn release_tests_and_targeted_replay() {
        assert!(
            tests(true)
                .get_args()
                .eq(["test", "--locked", "--workspace", "--release"])
        );
        assert!(replay(true, Some("message_bytes")).get_args().eq([
            "test",
            "--locked",
            "--manifest-path",
            FUZZ,
            "--release",
            "--bin",
            "message_bytes"
        ]));
    }

    #[test]
    fn existing_output_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("results");
        output_dir("message_bytes", Some(output.clone())).unwrap();
        assert_eq!(
            output_dir("message_bytes", Some(output))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }
}
