{
  inputs = {
    crane.url = "github:ipetkov/crane/v0.24.0";
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    devshell = {
      url = "github:numtide/devshell";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, nixpkgs, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.devshell.flakeModule ];
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      perSystem =
        { system, ... }:
        let
          pkgs = import nixpkgs {
            inherit system;
            config.allowUnfreePredicate = package: package.pname or "" == "gentrail-local";
          };
          package = import ./package.nix {
            inherit pkgs;
            craneLib = inputs.crane.mkLib pkgs;
          };
        in
        {
          formatter = pkgs.nixfmt;
          packages.default = package;
          checks.default = package;
          devShells = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            darwin = pkgs.mkShell {
              packages = with pkgs; [
                rustup
                cargo-zigbuild
                llvmPackages.bintools
                cmake
                perl
              ];
              RUSTUP_TOOLCHAIN = "1.99.1";
              CARGO_TARGET_DIR = "target/zig-darwin";
              shellHook = ''
                export CARGO_ZIGBUILD_CACHE_DIR="$PWD/$CARGO_TARGET_DIR/cache"
              '';
              # Zig defaults to macOS 15. cargo-zigbuild drops extra -target arguments,
              # so set the native release minimums on its C and linker invocations.
              CARGO_ZIGBUILD_ZIG_COMMAND = pkgs.writeShellScript "zig-darwin" ''
                args=("''${@/#aarch64-macos-none/aarch64-macos.11.0-none}")
                exec ${pkgs.zig}/bin/zig "''${args[@]/#x86_64-macos-none/x86_64-macos.10.12-none}"
              '';
            };
          };
          devshells.default = {
            packages = with pkgs; [
              ast-grep
              cargo
              clippy
              cmake
              (mdformat.withPlugins (plugins: [ plugins.mdformat-gfm ]))
              nixfmt
              perl
              rustc
              rustfmt
            ];
            commands = [
              {
                name = "check-policy";
                command = ''
                  set -eu
                  nixfmt --check flake.nix package.nix
                  mdformat --check --wrap 80 --number *.md docs/*.md tests/fixtures/*.md
                  ast-grep test --skip-snapshot-tests
                  ast-grep scan src
                '';
              }
              {
                name = "check";
                command = ''
                  set -eu
                  check-policy
                  cargo fmt --all --check
                  cargo clippy --locked --all-targets -- -D warnings
                  cargo test --locked --all-targets
                '';
              }
            ];
          };
        };
    };
}
