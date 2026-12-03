# Den aspects (github:denful/den, or vic/dungeon). Import them with
#   imports = [ (inputs.den.namespace "gopass-spectre" [ inputs.gopass-spectre ]) ];
# and include one in a user aspect:
#   den.aspects.ash.includes = [ gopass-spectre.browser ];
{
  gopass-spectre = {
    # The gopass-spectre CLI plus gopass from master.
    cli = {
      description = "gopass-spectre CLI and gopass (master)";
      homeManager = {
        imports = [ ./hm-module.nix ];
        programs.gopass-spectre.enable = true;
      };
    };
    # The CLI, plus browser autofill and passkeys: the native messaging host
    # for Chromium-family browsers and Firefox, and the passkey extension.
    browser = {
      description = "gopass-spectre CLI, browser autofill and gopass passkeys";
      homeManager = {
        imports = [ ./hm-module.nix ];
        programs.gopass-spectre = {
          enable = true;
          browser.enable = true;
        };
      };
    };
  };
}
