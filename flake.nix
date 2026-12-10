{
  description = "Unlock-once post-quantum agenix CLI for humans and agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      inherit ((builtins.fromTOML (builtins.readFile ./pyproject.toml)).project) version description;
      forAllSystems =
        f:
        lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ] (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        _system: pkgs: rec {
          default = agesecrets;
          agesecrets = pkgs.python3Packages.buildPythonApplication {
            pname = "agesecrets";
            inherit version;
            pyproject = true;
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./pyproject.toml
                ./README.md
                ./LICENSE
                ./src
              ];
            };
            build-system = [ pkgs.python3Packages.setuptools ];
            dependencies = [ ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            # Do not put the package's Python ahead of the caller's Python for exec and shell.
            dontWrapPythonPrograms = true;
            postFixup = ''
              cat > "$out/bin/agesecrets" <<EOF
              #!${pkgs.python3.interpreter} -s
              import sys

              sys.path.insert(0, "$out/${pkgs.python3.sitePackages}")
              from agesecrets.cli import main

              raise SystemExit(main())
              EOF

              # Prefer the bundled PQ-capable age, but keep the user's Git first.
              wrapProgram "$out/bin/agesecrets" \
                --prefix PATH : ${lib.makeBinPath [ pkgs.age ]} \
                --suffix PATH : ${lib.makeBinPath [ pkgs.git ]}
            '';
            # The full pytest suite needs Nix, which is unavailable in the build sandbox.
            doCheck = false;
            pythonImportsCheck = [ "agesecrets" ];
            meta = {
              inherit description;
              homepage = "https://github.com/basnijholt/agesecrets";
              license = lib.licenses.mit;
              mainProgram = "agesecrets";
            };
          };
        }
      );

      apps = forAllSystems (
        system: _pkgs: rec {
          default = agesecrets;
          agesecrets = {
            type = "app";
            program = lib.getExe self.packages.${system}.agesecrets;
            meta = { inherit description; };
          };
        }
      );

      overlays.default = final: _prev: {
        agesecrets = self.packages.${final.stdenv.hostPlatform.system}.agesecrets;
      };

      devShells = forAllSystems (
        _system: pkgs: {
          default = pkgs.mkShell {
            packages = with pkgs; [
              age
              git
              python3
              uv
            ];
          };
        }
      );

      checks = forAllSystems (
        system: pkgs: {
          agesecrets = self.packages.${system}.agesecrets;
          smoke = pkgs.runCommand "agesecrets-smoke" { } ''
            # Invoke fixture tools by absolute path so only the wrapper can supply age and Git.
            export PATH=${
              lib.makeBinPath [
                pkgs.bash
                pkgs.coreutils
                pkgs.diffutils
                pkgs.gnugrep
                pkgs.jq
              ]
            }
            export HOME="$TMPDIR/home" GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1
            unset PYTHONPATH NIX_PYTHONPATH
            mkdir -p "$HOME" "$TMPDIR/repo" "$TMPDIR/bin"
            cd "$TMPDIR/repo"

            agesecrets=${lib.getExe self.packages.${system}.agesecrets}
            git=${pkgs.git}/bin/git
            test "$("$agesecrets" --version)" = "agesecrets ${version}"
            "$agesecrets" --help > /dev/null

            "$git" init -q
            printf '*.age diff=age\n' > .gitattributes
            ${pkgs.age}/bin/age-keygen -pq -o "$TMPDIR/smoke.key"
            recipient=$(${pkgs.age}/bin/age-keygen -y "$TMPDIR/smoke.key")
            [[ "$recipient" == age1pq1* ]]
            printf '[files."secrets/token.age"]\nrecipients = [{ key = "%s" }]\n' "$recipient" > secrets.toml

            printf '%s\n' 'synthetic Nix smoke test' > "$TMPDIR/expected"
            "$agesecrets" --no-op --no-input set token --stdin < "$TMPDIR/expected"
            "$agesecrets" --no-op --no-input --identity "$TMPDIR/smoke.key" decrypt token --stdout > "$TMPDIR/actual"
            cmp "$TMPDIR/expected" "$TMPDIR/actual"
            "$agesecrets" --no-op --no-input --identity "$TMPDIR/smoke.key" check
            "$agesecrets" --no-op --no-input doctor --json > doctor.json
            jq -e '.ok and (.data.tools == {age: true, git: true, nix: false, op: false})' doctor.json

            # A wrapped CLI must not displace Python from the caller's PATH or export its import paths.
            ln -s ${pkgs.coreutils}/bin/false "$TMPDIR/bin/python3"
            export PATH="$TMPDIR/bin:$PATH"
            "$agesecrets" --no-op --no-input --identity "$TMPDIR/smoke.key" exec -- sh -c '
              actual=$(command -v python3)
              printf "exec python3: %s\n" "$actual"
              test "$actual" = "$1" && test -z "''${PYTHONPATH+x}''${NIX_PYTHONPATH+x}"
            ' sh "$TMPDIR/bin/python3"

            # Git launches the private textconv entry point in a new Python process.
            "$git" add .gitattributes secrets/token.age
            "$git" -c user.name=Smoke -c user.email=smoke@example.invalid commit -qm fixture
            printf '%s\n' 'updated synthetic Nix smoke test' \
              | "$agesecrets" --no-op --no-input set token --stdin
            "$agesecrets" --no-op --no-input --identity "$TMPDIR/smoke.key" diff > "$TMPDIR/diff"
            grep -Fx -- '-synthetic Nix smoke test' "$TMPDIR/diff"
            grep -Fx -- '+updated synthetic Nix smoke test' "$TMPDIR/diff"

            touch "$out"
          '';
        }
      );
    };
}
