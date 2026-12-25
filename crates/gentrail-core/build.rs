// Nightlies share the version of the last release. The workflow names the commit
// in GENTRAIL_BUILD, so that people can tell two of them apart.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GENTRAIL_BUILD");
    let version =
        std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|e| panic!("CARGO_PKG_VERSION: {e}"));
    match std::env::var("GENTRAIL_BUILD") {
        Ok(build) if !build.is_empty() => {
            println!("cargo:rustc-env=GENTRAIL_VERSION={version} ({build})");
        }
        _ => println!("cargo:rustc-env=GENTRAIL_VERSION={version}"),
    }
}
