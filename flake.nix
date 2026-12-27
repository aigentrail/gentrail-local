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
          # Run Bazel directly without buildFHSEnv/bwrap so it works on NixOS
          # hosts that restrict user namespaces (e.g. systemd runners). Host
          # exec tools and test binaries use Nix's dynamic linker while release
          # cross-builds stay zero-sysroot (static musl, Mach-O, LLVM-MinGW UCRT).
          bazelWrapped = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
            let
              bazelActionPath = pkgs.lib.makeBinPath (
                with pkgs;
                [
                  bash
                  coreutils
                  diffutils
                  findutils
                  gawk
                  git
                  gnugrep
                  gnumake
                  gnused
                  gnutar
                  gzip
                  jq
                  perl
                  sqlite
                  tmux
                  which
                ]
              );
              nixElfInterpreter =
                if pkgs.stdenv.hostPlatform.isAarch64 then
                  "${pkgs.glibc}/lib/ld-linux-aarch64.so.1"
                else
                  "${pkgs.glibc}/lib/ld-linux-x86-64.so.2";
              nixElfRpath = pkgs.lib.makeLibraryPath [
                pkgs.glibc
                pkgs.stdenv.cc.cc.lib
                pkgs.zlib
              ];
              nixBazelrc = pkgs.writeText "nix-bazelrc" ''
                common --repo_env=NIX_ELF_INTERPRETER=${nixElfInterpreter}
                common --repo_env=NIX_ELF_RPATH=${nixElfRpath}
                common --repo_env=NIX_PATCHELF=${pkgs.patchelf}/bin/patchelf
                build --disk_cache=~/.cache/bazel-disk
                build --experimental_disk_cache_gc_max_size=16G
                build --spawn_strategy=processwrapper-sandbox,local
                build --action_env=PATH=${bazelActionPath}
                build --host_action_env=PATH=${bazelActionPath}
                build --host_linkopt=-Wl,--dynamic-linker=${nixElfInterpreter}
                build --host_linkopt=-Wl,-rpath,${nixElfRpath}
                test --test_env=PATH=${bazelActionPath}
                test --linkopt=-Wl,--dynamic-linker=${nixElfInterpreter}
                test --linkopt=-Wl,-rpath,${nixElfRpath}
                run --linkopt=-Wl,--dynamic-linker=${nixElfInterpreter}
                run --linkopt=-Wl,-rpath,${nixElfRpath}
              '';
            in
            pkgs.writeShellScriptBin "bazel" ''
              export SHELL=${pkgs.bash}/bin/bash
              exec ${pkgs.bazel_9}/bin/bazel --bazelrc=${nixBazelrc} "$@"
            ''
          );
        in
        {
          formatter = pkgs.nixfmt;
          packages.default = package;
          checks = {
            default = package;
          }
          // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
            tui = pkgs.testers.runNixOSTest {
              name = "gentrail-tui";
              nodes.machine = {
                users.users.tester.isNormalUser = true;
                environment.systemPackages = [
                  package
                  pkgs.tmux
                  pkgs.sqlite
                ];
              };
              testScript = ''
                import shlex

                machine.wait_for_unit("multi-user.target")

                def user(command: str) -> str:
                    return machine.succeed("su - tester -c " + shlex.quote(command))

                def screen(text: str) -> None:
                    command = "tmux capture-pane -p | grep -F " + shlex.quote(text)
                    machine.wait_until_succeeds("su - tester -c " + shlex.quote(command), timeout=30)

                user("mkdir -p .claude/projects")
                for name in ("first", "second"):
                    user(
                        "sed 's/private-canary task/No, run the tests/' "
                        f"${./tests/fixtures/claude.jsonl} > .claude/projects/{name}.jsonl"
                    )
                session = (
                    "set -e; echo shell-before; saved=$(stty -g); "
                    "gentrail tui --scope user --as-of 2026-02-01T00:00:00Z --theme dark; "
                    "test \"$saved\" = \"$(stty -g)\"; echo shell-restored; read -r answer"
                )
                user("tmux -u new-session -d -x 132 -y 32 bash -c " + shlex.quote(session))
                screen("What could I automate?")
                screen("Agents")
                assert user("tmux display-message -p '#{alternate_on}'").strip() == "1"
                user("tmux send-keys Enter")
                screen("Scan with")
                screen("What Gentrail does")
                sessions = "sqlite3 -readonly .gentrail/history.db 'SELECT count(*) FROM sessions'"
                assert user(sessions).strip() == "0"
                user("tmux send-keys Enter")
                screen("Avoid repeating failed commands")
                screen("PROPOSED CHANGE")
                screen("2 matches across 2 sessions")
                assert user(sessions).strip() == "2"
                assert "private-canary" not in user("tmux capture-pane -p")
                user("tmux send-keys Down")
                screen("Run focused tests before reporting completion")
                user("tmux send-keys Up")
                screen("After two identical failures")
                user("tmux send-keys 2")
                screen("Activity by agent")
                screen("Session friction")
                user("tmux send-keys 3")
                screen("Rule hooks · Current configuration")
                user("tmux send-keys 4")
                screen("Settings")
                screen("PII detection")
                user("tmux send-keys Escape")
                user("tmux send-keys q")
                screen("shell-restored")
                screen("shell-before")
                assert user("tmux display-message -p '#{alternate_on}'").strip() == "0"
              '';
            };
          };
          devshells.default = {
            packages =
              with pkgs;
              [
                ast-grep
                cargo
                clippy
                cmake
                jq
                (mdformat.withPlugins (plugins: [ plugins.mdformat-gfm ]))
                nixfmt
                perl
                rustc
                rustfmt
                sqlite
                tmux
              ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
                bazelWrapped
                pkgs.mold
              ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
                pkgs.bazel_9
              ];
            commands = [
              {
                name = "check-policy";
                command = ''
                  set -eu
                  nixfmt --check flake.nix package.nix
                  git ls-files -z '*.md' | xargs -0 mdformat --check --wrap 80 --number
                  ast-grep test -c .ast-grep/sgconfig.yml --skip-snapshot-tests
                  cargo test --locked -p gentrail-policy-ratchet
                  if [ -n "''${POLICY_BASE:-}" ]; then
                    cargo run --locked -p gentrail-policy-ratchet --bin slop -- check --base "$POLICY_BASE"
                  else
                    cargo run --locked -p gentrail-policy-ratchet --bin slop -- check
                  fi
                '';
              }
              {
                name = "check";
                command = ''
                  set -eu
                  check-policy
                  cargo fmt --all --check
                  cargo clippy --workspace --locked --all-targets -- -D warnings
                  # Mirror macOS /var -> /private/var symlinked TMPDIR locally.
                  real_tmp=$(mktemp -d)
                  trap 'rm -rf "$real_tmp"' EXIT
                  mkdir -p "$real_tmp/private/tmp"
                  ln -s "$real_tmp/private/tmp" "$real_tmp/var-tmp"
                  TMPDIR="$real_tmp/var-tmp" GENTRAIL_CREDSTORE=file cargo test --workspace --locked --all-targets
                  bash tools/smoke-onboarding.sh target/debug/gentrail
                '';
              }
            ];
          };
        };
    };
}
