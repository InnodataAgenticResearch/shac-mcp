{
  description = "shac-mcp: Self-authoring Shac Incident-to-Policy Ratchet MCP server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    shac-src = {
      url = "github:shac-project/shac/af4363d72836caa218a5f9d1412bf8eb8d253877";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      shac-src,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      shacFor = pkgs: pkgs.callPackage ./nix/shac.nix { src = shac-src; };
      pythonFor =
        pkgs:
        pkgs.python3.withPackages (
          ps: with ps; [
            hypothesis
            pytest
            pytest-cov
            pytest-randomly
            mypy
          ]
        );
      pytestFor =
        pkgs:
        lib.hiPrio (
          pkgs.writeShellScriptBin "pytest" ''
            exec ${pythonFor pkgs}/bin/python3 -m pytest "$@"
          ''
        );
      mypyFor =
        pkgs:
        lib.hiPrio (
          pkgs.writeShellScriptBin "mypy" ''
            exec ${pythonFor pkgs}/bin/python3 -m mypy "$@"
          ''
        );
      devTools =
        pkgs: with pkgs; [
          (pytestFor pkgs)
          (mypyFor pkgs)
          (shacFor pkgs)
          (pythonFor pkgs)
          ruff
          nixfmt
          statix
          deadnix
          shellcheck
          shfmt
          yamllint
          markdownlint-cli2
          nodejs_22
          prettier
          just
          git
        ];
      shacMcpFor =
        pkgs:
        pkgs.callPackage ./nix/shac-mcp.nix {
          shac = shacFor pkgs;
          toolPackages = [ pkgs.git ];
        };
      docsFor =
        pkgs:
        pkgs.stdenv.mkDerivation {
          pname = "shac-mcp-docs";
          version = "0.4.0";
          src = lib.fileset.toSource {
            root = ./.;
            fileset = ./docs;
          };
          npmRoot = "docs";
          npmDeps = pkgs.fetchNpmDeps {
            src = ./docs;
            hash = "sha256-Y2YCnPCRnHK8l3iIH1s66ymY04jbbE8x2Qt7zY/L3Lk=";
          };
          nativeBuildInputs = [
            pkgs.nodejs_22
            pkgs.npmHooks.npmConfigHook
          ];
          buildPhase = ''
            runHook preBuild
            cd docs
            npm run build
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            npm run lint
            runHook postCheck
          '';
          installPhase = ''
            cp -r build $out
          '';
        };
      docsServeFor =
        pkgs:
        pkgs.writeShellApplication {
          name = "shac-mcp-docs-serve";
          runtimeInputs = [ pkgs.python3 ];
          text = ''
            port="''${PORT:-3000}"
            echo "shac-mcp docs: http://127.0.0.1:$port   (Ctrl-C to stop)"
            echo "from a laptop: gcloud compute ssh <vm> -- -L $port:localhost:$port"
            exec python3 -m http.server --bind 127.0.0.1 "$port" --directory ${docsFor pkgs}
          '';
        };
    in
    {
      packages = forAllSystems (pkgs: {
        default = shacMcpFor pkgs;
        shac-mcp = shacMcpFor pkgs;
        shac = shacFor pkgs;
        docs = docsFor pkgs;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${shacMcpFor pkgs}/bin/shac-mcp";
          meta.description = "Run the shac-mcp stdio MCP server";
        };
        docs-serve = {
          type = "app";
          program = "${docsServeFor pkgs}/bin/shac-mcp-docs-serve";
          meta.description = "Build and serve shac-mcp Docusaurus docs on 127.0.0.1:3000";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = devTools pkgs;
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      checks = forAllSystems (pkgs: {
        shac-mcp = shacMcpFor pkgs;
        docs = docsFor pkgs;
        ci =
          pkgs.runCommand "shac-mcp-ci"
            {
              nativeBuildInputs = devTools pkgs;
            }
            ''
              cp -r ${self} src
              chmod -R u+w src
              cd src
              export HOME="$TMPDIR/home" LANG=C.UTF-8 TZ=UTC
              mkdir -p "$HOME"
              nixfmt --check flake.nix nix/shac.nix nix/shac-mcp.nix
              statix check flake.nix
              statix check nix/shac.nix
              statix check nix/shac-mcp.nix
              deadnix --fail flake.nix nix/shac.nix nix/shac-mcp.nix
              ruff format --check src tests
              ruff check src tests
              mypy --strict src tests
              pytest
              pytest
              git init -q
              git config user.email "ci@example.com"
              git config user.name "CI"
              git commit --allow-empty -q -m "root"
              git add -A
              git commit -q -m "ci"
              shac test
              shac check --all
              PYTHONPATH=src python3 tests/e2e_starter.py
              PYTHONPATH=src python3 -c 'from pathlib import Path; from shac_mcp.server import sync_runtime_docs; r = sync_runtime_docs(Path("."), design_file="docs/ARCHITECTURE.md", check_only=True); assert r["ok"], r'
              touch $out
            '';
      });
    };
}
