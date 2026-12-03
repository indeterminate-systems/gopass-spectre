# Home Manager module: programs.gopass-spectre.
#
#   programs.gopass-spectre.enable = true;           # CLI + gopass (master)
#   programs.gopass-spectre.browser.enable = true;   # autofill + passkeys
#
# Works with or without flakes: everything it builds comes from this repo.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.gopass-spectre;
  upstream = pkgs.callPackage ./gopass-master.nix { };

  # gopass's native messaging host name. Both extensions talk to it.
  hostName = "com.justwatch.gopass";
  ids = {
    gopassbridge.chromium = "kkhfnlkhiapbiehimabddjbimfaijdhk";
    gopassbridge.firefox = "{eec37db0-22ad-4bf1-9068-5ae08df8c7e9}";
    passkeys.chromium = "cahnmgainippjaplhkhhgaflkhmnimpf"; # from "key" in extension/manifest.json
    passkeys.firefox = "passkeys@gopass-spectre";
  };

  # Where each browser looks for per-user native messaging manifests (Linux).
  chromiumDirs = {
    chromium = "chromium";
    google-chrome = "google-chrome";
    brave = "BraveSoftware/Brave-Browser";
    vivaldi = "vivaldi";
  };
  firefoxDirs = {
    firefox = ".mozilla/native-messaging-hosts";
    librewolf = ".librewolf/native-messaging-hosts";
  };

  host = pkgs.writeShellScript "gopass-spectre-native-host" ''
    export PATH=${
      lib.makeBinPath (
        [
          cfg.package
          cfg.jsonapiPackage
        ]
        ++ lib.optional (cfg.browser.pinentryPackage != null) cfg.browser.pinentryPackage
      )
    }:"$PATH"
    export GOPASS_SPECTRE_JSONAPI=${lib.getExe cfg.jsonapiPackage}
    ${lib.optionalString (
      cfg.prefix != null
    ) "export GOPASS_SPECTRE_PREFIX=${lib.escapeShellArg cfg.prefix}"}
    exec ${lib.getExe cfg.package} jsonapi listen
  '';

  manifest =
    allowed:
    builtins.toJSON (
      {
        name = hostName;
        description = "gopass native messaging host (gopass-spectre in front of gopass-jsonapi)";
        path = "${host}";
        type = "stdio";
      }
      // allowed
    );

  chromiumManifest = manifest {
    allowed_origins = map (id: "chrome-extension://${id}/") (
      [
        ids.gopassbridge.chromium
        ids.passkeys.chromium
      ]
      ++ cfg.browser.extraChromiumIds
    );
  };
  firefoxManifest = manifest {
    allowed_extensions = [
      ids.gopassbridge.firefox
      ids.passkeys.firefox
    ]
    ++ cfg.browser.extraFirefoxIds;
  };

  selected = attrs: lib.filterAttrs (name: _: lib.elem name cfg.browser.browsers) attrs;
in
{
  options.programs.gopass-spectre = {
    enable = lib.mkEnableOption "gopass-spectre, Spectre passwords derived from settings kept in gopass";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalMD "gopass-spectre from this repository";
      description = "The gopass-spectre package.";
    };

    gopassPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = upstream.gopass;
      defaultText = lib.literalMD "gopass built from the pinned master commit";
      description = "gopass to install. Passkeys need a build with gopass#3709. Set to null to install gopass yourself.";
    };

    jsonapiPackage = lib.mkOption {
      type = lib.types.package;
      default = upstream.gopass-jsonapi;
      defaultText = lib.literalMD "gopass-jsonapi built from the pinned master commit";
      description = "gopass-jsonapi, which answers every browser request that gopass-spectre does not.";
    };

    prefix = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "spectre";
      description = "gopass folder for gopass-spectre's settings (GOPASS_SPECTRE_PREFIX). null keeps the default, `spectre`.";
    };

    browser = {
      enable = lib.mkEnableOption "browser autofill and passkeys through gopass's native messaging host";

      browsers = lib.mkOption {
        type = lib.types.listOf (lib.types.enum (lib.attrNames chromiumDirs ++ lib.attrNames firefoxDirs));
        default = [
          "chromium"
          "google-chrome"
          "brave"
          "firefox"
        ];
        description = "Browsers to register the native messaging host for. A browser that isn't installed ignores it.";
      };

      pinentryPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        example = lib.literalExpression "pkgs.pinentry-gnome3";
        description = ''
          pinentry for the master-secret prompt and passkey confirmations, added to the host's PATH.
          null uses `pinentry-program` from gpg-agent.conf, or `pinentry` on the browser's PATH.
        '';
      };

      extraChromiumIds = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "More Chromium extension IDs allowed to use the host.";
      };

      extraFirefoxIds = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "More Firefox add-on IDs allowed to use the host.";
      };

      extension = lib.mkOption {
        type = lib.types.package;
        default = pkgs.callPackage ./extension.nix { };
        defaultText = lib.literalMD "the passkey extension from this repository";
        description = "The passkey extension, linked to `$XDG_DATA_HOME/gopass-spectre/extension` for Load unpacked.";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        home.packages = [
          cfg.package
        ]
        ++ lib.optional (cfg.gopassPackage != null) cfg.gopassPackage;
        home.sessionVariables = lib.mkIf (cfg.prefix != null) { GOPASS_SPECTRE_PREFIX = cfg.prefix; };
      }
      (lib.mkIf cfg.browser.enable {
        home.packages = [ cfg.jsonapiPackage ];

        xdg.configFile = lib.mapAttrs' (
          _: dir:
          lib.nameValuePair "${dir}/NativeMessagingHosts/${hostName}.json" { text = chromiumManifest; }
        ) (selected chromiumDirs);

        home.file = lib.mapAttrs' (
          _: dir: lib.nameValuePair "${dir}/${hostName}.json" { text = firefoxManifest; }
        ) (selected firefoxDirs);

        xdg.dataFile."gopass-spectre/extension".source = cfg.browser.extension;
      })
    ]
  );
}
