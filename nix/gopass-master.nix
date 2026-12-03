# gopass and gopass-jsonapi built from master, pinned to the commits this
# repo is tested against. Passkeys need both (gopass#3709, gopass-jsonapi#259),
# and the nixpkgs releases do not have them yet. Update with nix/update-gopass.sh.
{
  lib,
  stdenv,
  buildGoModule,
  fetchgit,
  makeWrapper,
  git,
  gnupg,
  wl-clipboard,
  xclip,
}:

let
  pins = lib.importJSON ./gopass-master.json;
  runtimePath = lib.makeBinPath (
    [
      git
      gnupg
    ]
    ++ lib.optionals stdenv.hostPlatform.isLinux [
      wl-clipboard
      xclip
    ]
  );
  build =
    {
      pname,
      url,
      mainProgram,
      description,
    }:
    let
      pin = pins.${pname};
    in
    buildGoModule {
      inherit pname;
      version = "0-unstable-${pin.date}";
      src = fetchgit {
        inherit url;
        inherit (pin) rev hash;
      };
      inherit (pin) vendorHash;
      subPackages = [ "." ];
      env.CGO_ENABLED = 0;
      ldflags = [
        "-s"
        "-w"
        "-X main.version=${pin.version}"
      ];
      # Upstream's own CI runs the tests; they need a gpg/git setup we do not provide here.
      doCheck = false;
      nativeBuildInputs = [ makeWrapper ];
      # Tools are appended to PATH, so your own gpg/git take priority.
      postInstall = ''
        wrapProgram $out/bin/${mainProgram} --suffix PATH : ${runtimePath}
      '';
      meta = {
        inherit description mainProgram;
        homepage = url;
        license = lib.licenses.mit;
        platforms = lib.platforms.unix;
      };
    };
in
{
  gopass = build {
    pname = "gopass";
    url = "https://github.com/gopasspw/gopass";
    mainProgram = "gopass";
    description = "The slightly more awesome standard unix password manager for teams (master build)";
  };
  gopass-jsonapi = build {
    pname = "gopass-jsonapi";
    url = "https://github.com/gopasspw/gopass-jsonapi";
    mainProgram = "gopass-jsonapi";
    description = "Native messaging host for the gopass browser extensions (master build)";
  };
}
