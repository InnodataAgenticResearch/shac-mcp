{
  description = "shac-mcp: Self-authoring Shac Incident-to-Policy Ratchet MCP server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    shac-src = {
      url = "github:shac-project/shac/7cd3f482a04f0fa6c4432f00ca495b2cc4fb288e";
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
      shacMcpFor =
        pkgs:
        pkgs.callPackage ./nix/shac-mcp.nix {
          shac = shacFor pkgs;
          toolPackages = [ pkgs.git ];
        };
    in
    {
      packages = forAllSystems (pkgs: {
        default = shacMcpFor pkgs;
        shac-mcp = shacMcpFor pkgs;
        shac = shacFor pkgs;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${shacMcpFor pkgs}/bin/shac-mcp";
          meta.description = "Run the shac-mcp stdio MCP server";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            (pytestFor pkgs)
            (mypyFor pkgs)
            (shacFor pkgs)
            (pythonFor pkgs)
            ruff
            nixfmt
            statix
            deadnix
            just
            git
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      checks = forAllSystems (pkgs: {
        shac-mcp = shacMcpFor pkgs;
        ci =
          pkgs.runCommand "shac-mcp-ci"
            {
              nativeBuildInputs = with pkgs; [
                (pytestFor pkgs)
                (mypyFor pkgs)
                (shacFor pkgs)
                (pythonFor pkgs)
                ruff
                nixfmt
                statix
                deadnix
                git
              ];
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
              PYTHONPATH=src python3 -c '
              import shutil, tempfile
              from pathlib import Path
              from shac_mcp.author import author_shac_rule
              from shac_mcp.cutover import default_command_runner
              with tempfile.TemporaryDirectory() as d:
                  repo = Path(d) / "starter"
                  shutil.copytree("examples/starter", repo)
                  default_command_runner(["git", "init", "-q"], repo)
                  default_command_runner(["git", "config", "user.email", "ci@example.com"], repo)
                  default_command_runner(["git", "config", "user.name", "CI"], repo)
                  default_command_runner(["git", "commit", "--allow-empty", "-q", "-m", "root"], repo)
                  default_command_runner(["git", "add", "-A"], repo)
                  default_command_runner(["git", "commit", "-q", "-m", "init"], repo)
                  t_res = default_command_runner(["shac", "test"], repo)
                  assert t_res.returncode == 0, t_res
                  res = author_shac_rule(
                      repo_root=repo,
                      rule_name="no_debug_pdb",
                      docstring="Forbid breakpoint() or pdb.set_trace() in source files.",
                      starlark_body=(
                          "def no_debug_pdb(ctx):\n"
                          "    for p in ctx.scm.affected_files():\n"
                          "        if p.endswith(\"_test.star\") or p == \"checks/policy.star\":\n"
                          "            continue\n"
                          "        if \"pdb.set_trace()\" in str(ctx.io.read_file(p)):\n"
                          "            ctx.emit.finding(level = \"error\", filepath = p, message = \"remove pdb\")\n"
                      ),
                      positive_fixtures={"app.py": "import pdb; pdb.set_trace()\n"},
                      negative_fixtures={"app.py": "print(\"ok\")\n"},
                      runner=default_command_runner,
                  )
                  assert res["ok"] is True, res
              '
              touch $out
            '';
      });
    };
}
