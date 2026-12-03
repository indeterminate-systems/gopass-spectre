{
  description = "Derive Spectre/Kaster passwords from settings kept in gopass, without storing them";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          upstream = pkgs.callPackage ./nix/gopass-master.nix { };
        in
        {
          default = pkgs.callPackage ./nix/package.nix { };
          gopass-spectre = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          # gopass and gopass-jsonapi from master: passkeys need both.
          inherit (upstream) gopass gopass-jsonapi;
          extension = pkgs.callPackage ./nix/extension.nix { };
        }
      );

      overlays.default = final: _prev: {
        gopass-spectre = final.callPackage ./nix/package.nix { };
        gopass-master = (final.callPackage ./nix/gopass-master.nix { }).gopass;
        gopass-jsonapi-master = (final.callPackage ./nix/gopass-master.nix { }).gopass-jsonapi;
      };

      # programs.gopass-spectre for Home Manager.
      homeManagerModules.default = ./nix/hm-module.nix;
      homeModules.default = ./nix/hm-module.nix;

      # Den / vic/dungeon aspects: gopass-spectre.cli and gopass-spectre.browser.
      #   imports = [ (inputs.den.namespace "gopass-spectre" [ inputs.gopass-spectre ]) ];
      denful = import ./nix/den.nix;

      checks = forAllSystems (pkgs: {
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.gopls
            (pkgs.callPackage ./nix/gopass-master.nix { }).gopass
          ]
          ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.wl-clipboard;
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
