#![forbid(unsafe_code)]

#[path = "support/admission.rs"]
mod admission;
#[path = "support/audit.rs"]
mod audit;
#[path = "support/http.rs"]
mod http;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "../../test-support/proptest.rs"]
mod proptest_config;
#[path = "support/provision.rs"]
mod provision;
#[path = "support/storage.rs"]
mod storage;

use proptest::prelude::*;
use storage::{check_log_storage, check_witness_recovery};

#[test]
fn submission_credentials_and_emergency_revocations() {
    for mode in [0, 8, 9, 10, 11, 12, 25, 32, 40, 64, 96, 160, 193, 224] {
        http::check_submission_auth(mode, &[]);
    }
}

#[test]
fn reference_admissions() {
    let vectors = key_events::vector::Vector(include_str!("../../vectors/admission.txt"));
    for name in ["global_cap", "signing_only", "rotation"] {
        let data = vectors.bytes_vec(name);
        let policy = admission::limits(data[0], data[1], 10);
        let (records, tail) = data[2..].as_chunks::<6>();
        assert!(tail.is_empty());
        let steps: Vec<_> = records.iter().map(|b| (b[0], b[1])).collect();
        let trace = admission::check_recovery(policy, &steps);
        for (result, &[op, time, hi, lo, delay, size]) in trace.into_iter().zip(records) {
            assert_eq!(
                result,
                (
                    u16::from_be_bytes([hi, lo]),
                    u64::from(delay),
                    u64::from(size)
                ),
                "{name}: operation {op} at {time}"
            );
        }
    }
}

#[test]
fn http_boundaries_and_reference_replies() {
    for (mode, bytes) in [
        (6, &[][..]),
        (7, &[]),
        (6, &[1]),
        (15, &[0]),
        (7, &[0; 5000]),
        (2, &[0; 8862]),
        (3, &[0; 8933]),
        (23, &[]),
        (39, &[]),
        (135, &[]),
        (0, b"0/01"),
        (0, b"%30/0"),
    ] {
        http::check_request(mode, bytes);
    }
    for mode in [4, 5, 132, 20, 36, 68] {
        http::check_reply(mode, &[]);
    }
}

#[test]
fn reopen_at_every_boundary() {
    check_log_storage(&[0, 1, 12, 5, 13, 14, 8, 7, 12, 77, 78, 15].map(|op| op | 128));
    check_witness_recovery(&[171, 3, 199]);
    check_witness_recovery(&[0, 33, 1, 10, 66, 2, 2, 3, 1].map(|op| op | 128));
}

proptest! {
    #![proptest_config(proptest_config::proptest_config(64, file!()))]

    #[test]
    fn audit_replay(ops in prop::collection::vec(
        prop_oneof![3 => 0..16u8, 1 => any::<u8>()], 0..=16
    )) {
        audit::check_replay(&ops);
    }
}

proptest! {
    #![proptest_config(proptest_config::proptest_config(16, file!()))]

    #[test]
    fn audit_storage(case in any::<[u8; 6]>()) {
        audit::check_snapshot(case);
    }

    #[test]
    fn competing_admissions(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        admission::check_admission(&ops);
    }

    #[test]
    fn checkpoint_publication(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        admission::check_publication(&ops);
    }

    #[test]
    fn admission_windows(
        cap in 0..=6u8, identity in 0..=4u8, width in prop_oneof![1..=32u32, 1..=u32::MAX],
        ops in prop::collection::vec((0..16u8,
            prop_oneof![0..32u64, any::<u64>(), Just(u64::MAX), Just(0)]), 1..=64),
    ) {
        admission::check_policy(admission::limits(cap, identity, width), ops);
    }

    #[test]
    fn admission_recovery(cap in 0..=3u8, identity in 0..=2u8,
        ops in prop::collection::vec((any::<u8>(), 0..=23u8), 1..=12),
    ) {
        admission::check_recovery(admission::limits(cap, identity, 10), &ops);
    }

    #[test]
    fn deployment_pins(
        threshold in 0..=9u8, faults in 0..=5u8,
        labels in prop::collection::vec(0..=12u8, 0..=8),
    ) {
        provision::check_deployment(threshold, faults, &labels);
    }

    #[test]
    fn operator_key_files(
        len in prop_oneof![0..40usize, 2590..2596usize],
        seed in any::<[u8; 32]>(), mutation in any::<[u8; 3]>(),
    ) {
        let file: Vec<_> = seed.into_iter().cycle().take(len).collect();
        provision::check_files(0, &file);
        provision::check_files(1, &file);
        provision::check_files(1, &seed);
        provision::check_files(2, &mutation);
    }

    #[test]
    fn keygen_never_replaces_existing_output(
        old in prop::collection::vec(any::<u8>(), 0..=128), generate in any::<bool>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("seed"), provision::FIXTURE.bytes::<32>("seed")).unwrap();
        std::fs::write(root.join("occupied"), &old).unwrap();
        let args: &[&str] = if generate { &["generate", "occupied"] } else { &["public", "seed", "occupied"] };
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_actual-trash-keygen"))
            .current_dir(root).args(args).output().unwrap();
        prop_assert_eq!(result.status.code(), Some(1));
        prop_assert!(result.stdout.is_empty());
        prop_assert_eq!(std::fs::read(root.join("occupied")).unwrap(), old);
        prop_assert_eq!(std::fs::read_dir(root).unwrap().count(), 2);
    }

    #[test]
    fn submission_auth(mode in any::<u8>(), data in prop::collection::vec(any::<u8>(), 0..96)) {
        http::check_submission_auth(mode, &data);
    }

    #[test]
    fn http_framing(mode in any::<u8>(), data in prop::collection::vec(any::<u8>(), 0..200)) {
        http::check_request(mode, &data);
    }

    #[test]
    fn raw_interval_syntax(mode in 0..=1u8, start in any::<u64>(), end in any::<u64>(),
                       prefix in prop_oneof![Just(""), Just("0"), Just("+"), Just("%30")]) {
        http::check_request(mode, format!("{prefix}{start}/{end}").as_bytes());
    }

    #[test]
    fn witness_response_classification(mode in any::<u8>(), data in prop::collection::vec(any::<u8>(), 0..80)) {
        http::check_reply(mode, &data);
    }

    #[test]
    fn log_matches_model(ops in prop::collection::vec(any::<u8>(), 1..=10)) {
        check_log_storage(&ops);
    }

    #[test]
    fn resume_pending_round(reopen in any::<u16>(), reverse in any::<bool>(), width in 0..5u8) {
        let (a, b) = if reverse { (14, 13) } else { (13, 14) };
        let mut ops = [0, 1, 12, a, 5, b, 8, 7, 12, a + 64, 15 + 16 * width, b + 64];
        for (i, op) in ops.iter_mut().enumerate() {
            if reopen & (1 << i) != 0 { *op |= 128; }
        }
        check_log_storage(&ops);
    }

    #[test]
    fn witness_matches_model(ops in prop::collection::vec(any::<u8>(), 1..=10)) {
        check_witness_recovery(&ops);
    }
}
