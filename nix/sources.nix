# Pinned sources for builds without flakes. Update with:
#   curl -sI https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz | grep -i location
#   nix-prefetch-url --unpack <that url>
{
  nixpkgs = builtins.fetchTarball {
    url = "https://releases.nixos.org/nixos/unstable/nixos-27.05pre1133805.c555305170f8/nixexprs.tar.xz";
    sha256 = "0vpilz0djyip27iiv7j8nxjvl7fn7r9ggyc4ka32n7w5cn43d68p";
  };
}
