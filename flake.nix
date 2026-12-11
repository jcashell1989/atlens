{
  description = "atlens — Schema-agnostic Postgres query engine, blob indexer, and MCP server for ATProto PDSs & personalspaces";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (_system: pkgs: rec {
        atlens = pkgs.rustPlatform.buildRustPackage {
          pname = "atlens";
          version = "0.1.0";
          src = self;

          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = [ pkgs.pkg-config ];

          meta = with pkgs.lib; {
            description = "Schema-agnostic Postgres query engine, blob indexer, and MCP server for ATProto PDS repositories and personalspaces";
            homepage = "https://tangled.org/julian.levhicks.com/atlens";
            license = with licenses; [ mit asl20 ];
            mainProgram = "atlens";
          };
        };

        default = atlens;
      });

      apps = forAllSystems (system: _pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${system}.atlens}/bin/atlens";
          meta = {
            description = "Run atlens CLI, HTTP API, or MCP server";
          };
        };
      });

      devShells = forAllSystems (_system: pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            clippy
            rustfmt
            pkg-config
          ];
        };
      });
    };
}
