use std::path::PathBuf;
use std::sync::OnceLock;

/// Resolves the `gentrail` binary path under both Cargo (compile-time
/// `CARGO_BIN_EXE_gentrail`) and Bazel (runtime runfiles path, canonicalized
/// once so tests that change `current_dir` or write hook commands keep a valid
/// absolute path).
///
/// The program can store the key of a connection. Without the setting it would go
/// to the real keychain of the person who runs the tests, also with a temporary home.
pub fn gentrail_bin() -> &'static str {
    static BIN: OnceLock<String> = OnceLock::new();
    BIN.get_or_init(|| {
        assert_eq!(
            std::env::var("GENTRAIL_CREDSTORE").as_deref(),
            Ok("file"),
            "run these tests with GENTRAIL_CREDSTORE=file"
        );
        let raw = std::env::var_os("CARGO_BIN_EXE_gentrail")
            .map(PathBuf::from)
            .or_else(|| option_env!("CARGO_BIN_EXE_gentrail").map(PathBuf::from))
            .unwrap_or_else(|| panic!("CARGO_BIN_EXE_gentrail is not set"));
        let resolved = std::fs::canonicalize(&raw).unwrap_or(raw);
        resolved.to_string_lossy().into_owned()
    })
    .as_str()
}
