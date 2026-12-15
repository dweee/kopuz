{
  description = "Kopuz with native Qobuz support";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/740ec0e8f41ef267193e728611fcdc4b8ddc44c0";
  # A flake input, not fetchFromGitHub + import: evaluation must not need a
  # build, or the release gate's no-build retained-root evaluation fails.
  inputs.crane.url = "github:ipetkov/crane/5b11710bb76ad7a97764dc630775a89d34d8c019";
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay/620b6d10bec8609fc1978eeab96076a56cbf8221";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  # The legacy Dioxus app is upstream's apps/legacy submodule, which a GitHub
  # flake fetch leaves empty. Held at the submodule's commit
  # (scripts/flake-apps.sh check); move both together.
  inputs.kopuz-legacy = {
    url = "github:Kopuz-org/kopuz-legacy/d74dae5cc0cda969c73f776e05e45b76042c6cad";
    flake = false;
  };
  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      kopuz-legacy,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
          config.allowUnfree = false;
        };
      packagesFor =
        system:
        let
          pkgs = pkgsFor system;
        in
        pkgs.callPackage ./nix/package.nix {
          gitRev = self.rev or self.dirtyRev or null;
          legacySource = kopuz-legacy;
          craneLib = (crane.mkLib pkgs).overrideToolchain (
            p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml
          );
        };
    in
    {
      packages = nixpkgs.lib.genAttrs systems (system: {
        default = packagesFor system;
        kopuz = packagesFor system;
      });
      checks = nixpkgs.lib.genAttrs systems (system: {
        qobuz = (packagesFor system).qobuzTests;
        legacy-clippy = (packagesFor system).legacyClippy;
      });
      devShells = nixpkgs.lib.genAttrs systems (
        system:
        let
          pkgs = pkgsFor system;
          app = packagesFor system;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ app.buildPackage ];
            packages = [
              (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml)
              pkgs.clang
              pkgs.gitleaks
            ];
            RUSTY_V8_ARCHIVE = app.RUSTY_V8_ARCHIVE;
            SQLX_OFFLINE = "true";
          };
        }
      );
    };
}
