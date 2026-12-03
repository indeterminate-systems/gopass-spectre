# Entry point without flakes (for example Yen, npins or plain nix-build).
#
#   nix-build                       # uses the pinned nixpkgs in nix/sources.nix
#   import ./. { inherit pkgs; }    # uses your nixpkgs
{
  pkgs ? import (import ./nix/sources.nix).nixpkgs { },
}:
pkgs.callPackage ./nix/package.nix { }
