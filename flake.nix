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
          devshells.default = {
            packages = with pkgs; [
              ast-grep
              cargo
              clippy
              cmake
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
