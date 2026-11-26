# shac-mcp: Self-authoring Shac Incident-to-Policy Ratchet MCP server (shac-mcp)
# and optional 5-stage transactional Nix binary cutover harness (shac-cutover-harness).
{
  pkgs,
  shac,
  toolPackages ? [ ],
}:
pkgs.python3Packages.buildPythonApplication {
  pname = "shac-mcp";
  version = "0.1.0";
  pyproject = true;
  src = ./..;

  build-system = with pkgs.python3Packages; [
    setuptools
  ];

  makeWrapperArgs = [
    "--set-default"
    "SHAC_BIN"
    "${shac}/bin/shac"
  ]
  ++ pkgs.lib.optionals (toolPackages != [ ]) [
    "--suffix"
    "PATH"
    ":"
    (pkgs.lib.makeBinPath toolPackages)
  ];

  # Tests are run in flake checks (`pytest`); skip during binary packaging.
  doCheck = false;

  meta = {
    description = "Self-authoring Shac Incident-to-Policy Ratchet MCP server";
    homepage = "https://github.com/InnodataAgenticResearch/shac-mcp";
    license = pkgs.lib.licenses.asl20;
    mainProgram = "shac-mcp";
  };
}
