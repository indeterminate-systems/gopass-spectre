{
  lib,
  stdenv,
  buildGoModule,
  makeWrapper,
  wl-clipboard,
  xclip,
}:

buildGoModule (finalAttrs: {
  pname = "gopass-spectre";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../internal
      ../spectre
      ../testdata
    ];
  };

  vendorHash = "sha256-NI2/TBEJrjD/2XS68r7kRLHiW+FnSXQlw6v08CRkscE=";

  subPackages = [ "cmd/gopass-spectre" ];

  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
    "-X github.com/indeterminate-systems/gopass-spectre/internal/app.Version=${finalAttrs.version}"
  ];

  nativeBuildInputs = [ makeWrapper ];

  # Run the unit tests of every package, not only the subPackages.
  checkFlags = [ "-count=1" ];
  preCheck = ''
    export subPackages="./..."
  '';

  # gopass's clipboard package looks for wl-copy (Wayland) or xclip/xsel (X11).
  # They are appended to PATH, so a clipboard tool of your own takes priority.
  postInstall = lib.optionalString stdenv.hostPlatform.isLinux ''
    wrapProgram $out/bin/gopass-spectre \
      --suffix PATH : ${
        lib.makeBinPath [
          wl-clipboard
          xclip
        ]
      }
  '';

  meta = {
    description = "Derive Spectre/Kaster passwords from settings kept in gopass, without storing them";
    homepage = "https://github.com/indeterminate-systems/gopass-spectre";
    mainProgram = "gopass-spectre";
    platforms = lib.platforms.unix;
  };
})
