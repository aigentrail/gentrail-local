{ pkgs, craneLib }:
let
  root = ./.;
  source = pkgs.lib.fileset.toSource {
    inherit root;
    fileset = pkgs.lib.fileset.unions [
      ./Cargo.toml
      ./rustfmt.toml
      ./LICENSE
      ./Cargo.lock
      ./crates
      ./docs/agent-setup.md
      ./install.sh
      ./.github/workflows/nightly-release.yml
      ./src
      ./tests
      ./tools/slop
    ];
  };
  common = {
    pname = "gentrail-local";
    version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    src = source;
    strictDeps = true;
    cargoTestCommand = "cargo test";
    cargoTestExtraArgs = "--all-targets";
    env = {
      CARGO_PROFILE_DEV_DEBUG = "0";
      GENTRAIL_CREDSTORE = "file";
    }
    // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isMusl {
      RUSTFLAGS = "-C target-feature=+crt-static";
    };
    # The locked crates build SQLite and AWS-LC from source, including for musl.
    dontUseCmakeConfigure = true;
    preBuild = ''
      unset AWS_LC_SYS_USE_SYSTEM
      export LIBSQLITE3_SYS_USE_PKG_CONFIG=0
    '';
    nativeBuildInputs = [
      pkgs.buildPackages.cmake
      pkgs.buildPackages.perl
      pkgs.buildPackages.rustfmt
      pkgs.buildPackages.clippy
    ];
    doCheck = pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform;
  };
  # Keep checks in Cargo's dev/test profiles instead of linking every test with release LTO.
  cargoArtifacts = craneLib.buildDepsOnly (
    common
    // {
      cargoCheckCommand = "cargo check";
      cargoTestExtraArgs = "--all-targets --no-run";
    }
  );
in
craneLib.buildPackage (
  common
  // {
    inherit cargoArtifacts;
    passthru.dependencies = cargoArtifacts;
    postInstall = ''
      ln -s gentrail "$out/bin/gentrail-local"
      install -Dm644 LICENSE "$out/share/licenses/gentrail-local/LICENSE"
    '';
    postCheck = ''
      cargo fmt --all -- --check
      cargo clippy --offline --locked --all-targets -- -D warnings
    '';
    meta = {
      description = "Offline local agent transcript scan and CEL rule evaluation";
      license = pkgs.lib.licenses.elastic20;
      mainProgram = "gentrail";
    };
  }
)
