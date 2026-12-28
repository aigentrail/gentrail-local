// Nightlies share the version of the last release. The workflow names the commit
// in GENTRAIL_BUILD, so that people can tell two of them apart.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GENTRAIL_BUILD");
    println!("cargo:rerun-if-env-changed=GENTRAIL_BUILD_FILE");
    let version =
        std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|e| panic!("CARGO_PKG_VERSION: {e}"));
    let build = std::env::var("GENTRAIL_BUILD")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let rel = std::env::var("GENTRAIL_BUILD_FILE").ok()?;
            let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
            let path = std::path::Path::new(&manifest_dir).join(&rel);
            println!("cargo:rerun-if-changed={}", path.display());
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read GENTRAIL_BUILD_FILE ({}): {e}", path.display()));
            let trimmed = raw.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
    match build {
        Some(build) => println!("cargo:rustc-env=GENTRAIL_VERSION={version} ({build})"),
        None => println!("cargo:rustc-env=GENTRAIL_VERSION={version}"),
    }
}
