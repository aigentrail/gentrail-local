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
                screen("Example finding")
                assert user("tmux display-message -p '#{alternate_on}'").strip() == "1"
                user("tmux send-keys Enter")
                screen("Scan with")
                screen("Local scan")
                sessions = "sqlite3 -readonly .gentrail/history.db 'SELECT count(*) FROM sessions'"
                assert user(sessions).strip() == "0"
                user("tmux send-keys Enter")
                screen("Avoid repeating failed commands")
                screen("Suggested change")
                screen("2 matches across 2 sessions")
                assert user(sessions).strip() == "2"
                assert "private-canary" not in user("tmux capture-pane -p")
                user("tmux send-keys Down")
                screen("Run focused tests before reporting completion")
                user("tmux send-keys Up")
                screen("After two identical failures")
                user("tmux resize-window -x 80 -y 24")
                screen("Identical tool inputs")
                assert "Suggested change" not in user("tmux capture-pane -p")
                user("tmux send-keys e")
                screen("Full guidance")
                user("tmux send-keys Escape")
                screen("Identical tool inputs")
                user("tmux resize-window -x 150 -y 32")
                screen("Suggested change")
                screen("F6  Navigation")
                user("tmux send-keys F6 Enter")
                screen("2 sessions · 8 calls")
                screen("2 open suggestions")
                user("tmux send-keys F6 Up Enter")
                screen("Your work")
                user("tmux send-keys Down Down")
                screen("Who reviews a scan?")
                user("tmux send-keys Escape")
                screen("2 open suggestions")
                user("tmux send-keys h")
                screen("Rule hooks · Current configuration")
                user("tmux send-keys Escape")
                screen("2 open suggestions")
                user("tmux send-keys a")
                screen("Sensitive data protection is off")
                user("printf 'sensitive-canary@example.com' | gentrail protect-text omp tokenize output $HOME")
                user("tmux send-keys Enter")
                screen("Daily checks")
                screen("Token matches 1")
                assert "sensitive-canary@example.com" not in user("tmux capture-pane -p")
                user("tmux send-keys q")
                screen("shell-restored")
                screen("shell-before")
                assert user("tmux display-message -p '#{alternate_on}'").strip() == "0"
                assert "Daily checks" not in user("tmux capture-pane -p")
              '';
            };
          };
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
