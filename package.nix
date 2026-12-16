{ pkgs }:
let
  root = ./.;
  source = pkgs.lib.fileset.toSource {
    inherit root;
    fileset = pkgs.lib.fileset.unions [
      ./Cargo.toml
      ./LICENSE
      ./Cargo.lock
      ./src
      ./tests
    ];
  };
in
pkgs.rustPlatform.buildRustPackage {
  pname = "gentrail-local";
  version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
  src = source;
  sourceRoot = source.name;
  cargoLock.lockFile = ./Cargo.lock;
  env = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isMusl {
    RUSTFLAGS = "-C target-feature=+crt-static";
  };
  # The locked crates build SQLite and AWS-LC from source, including for musl.
  dontUseCmakeConfigure = true;
  preBuild = ''
    unset AWS_LC_SYS_USE_SYSTEM
    export LIBSQLITE3_SYS_USE_PKG_CONFIG=0
  '';
  postInstall = ''
    install -Dm644 LICENSE "$out/share/licenses/gentrail-local/LICENSE"
  '';
  nativeBuildInputs = [
    pkgs.buildPackages.cmake
    pkgs.buildPackages.perl
    pkgs.buildPackages.rustfmt
    pkgs.buildPackages.clippy
  ];
  doCheck = pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform;
  postCheck = ''
    cargo fmt --all -- --check
    cargo clippy --offline --locked --all-targets --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} -- -D warnings
  '';
  meta = {
    description = "Offline local agent transcript scan and CEL rule evaluation";
    license = pkgs.lib.licenses.elastic20;
    mainProgram = "gentrail";
  };
}
