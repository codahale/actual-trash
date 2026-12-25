#![allow(dead_code)]

pub fn proptest_config(
    default_cases: u32,
    source_file: &'static str,
) -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::with_source_file(source_file);
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = default_cases;
    }
    config
}
