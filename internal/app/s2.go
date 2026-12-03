package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
	"github.com/urfave/cli/v3"
)

// ErrNoS2 is returned when a derivation needs S2 and none is set up.
var ErrNoS2 = errors.New("no second secret (S2) is set up: pipe it into 'gopass-spectre s2 import'")

// ErrS2Mismatch is returned when the S2 entry doesn't match the stored s2-id.
var ErrS2Mismatch = errors.New("the S2 entry doesn't match the s2-id in the config: it was changed or replaced")

// maxS2Input bounds what s2 import reads from stdin.
const maxS2Input = 4096

// s2Commands are the commands to set up the second secret.
func (a *App) s2Commands() *cli.Command {
	return &cli.Command{
		Name:  "s2",
		Usage: "the second secret (S2) for derived passkeys and spectre-v3-s2 passwords",
		Commands: []*cli.Command{
			{
				Name:  "import",
				Usage: "store S2 (64 hex digits on stdin, e.g. from 'bipsea derive -a hex -n 32') in gopass",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "entry", Usage: "gopass entry to store S2 in (default <prefix>/s2)"},
					&cli.BoolFlag{Name: "force", Usage: "replace a different S2 (every derived passkey and s2 password changes)"},
				},
				Action: a.s2Import,
			},
		},
	}
}

func (a *App) s2Import(ctx context.Context, cmd *cli.Command) error {
	raw, err := io.ReadAll(io.LimitReader(a.Stdin, maxS2Input))
	if err != nil {
		return fmt.Errorf("reading S2 from stdin: %w", err)
	}

	s2, err := spk1.ParseS2(string(raw))
	clear(raw)

	if err != nil {
		return err //nolint:wrapcheck
	}
	defer clear(s2)

	m, store, done, err := a.openStore(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	cfg, err := m.Config(ctx)
	if err != nil {
		return err
	}

	entry := cmd.String("entry")
	if entry == "" {
		entry = cfg.S2Entry
	}

	if entry == "" {
		entry = strings.Trim(cmd.String("prefix"), "/") + "/s2"
	}

	id := spk1.S2ID(s2)

	if cfg.S2ID != "" && cfg.S2ID != id && !cmd.Bool("force") {
		return fmt.Errorf("a different S2 (s2-id %s) is set up already; every derived passkey depends on it. Use --force to replace it", cfg.S2ID)
	}

	if old, err := store.Get(ctx, entry, "latest"); err == nil && old.Password() != "" {
		prev, perr := spk1.ParseS2(old.Password())
		if perr != nil || spk1.S2ID(prev) != id {
			if !cmd.Bool("force") {
				return fmt.Errorf("%s holds something else already; use --force to overwrite it", entry)
			}
		}
	}

	sec := secrets.NewAKV()
	sec.SetPassword(fmt.Sprintf("%x", s2))
	_ = sec.Set("scheme", spk1.Scheme)
	_ = sec.Set(keyS2Note, "second secret of gopass-spectre; back up the BIP-39 mnemonic it was derived from")

	if err := store.Set(ctx, entry, sec); err != nil {
		return fmt.Errorf("writing %s: %w", entry, err)
	}

	cfg.S2Entry, cfg.S2ID = entry, id
	if err := m.SaveConfig(ctx, cfg); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "S2 stored in %s (s2-id %s).\n", entry, id)

	if cfg.KeyID == "" {
		fmt.Fprintln(a.Stdout, "Derive any password once with your master secret, so its fingerprint is saved: derived passkeys need it.")
	}

	return nil
}

const keyS2Note = "note"

// loadS2 reads S2 from its gopass entry and checks it against the s2-id.
func loadS2(ctx context.Context, store meta.Store, cfg meta.Config) ([]byte, error) {
	if cfg.S2Entry == "" {
		return nil, ErrNoS2
	}

	sec, err := store.Get(ctx, cfg.S2Entry, "latest")
	if err != nil {
		return nil, fmt.Errorf("reading S2 entry %s: %w", cfg.S2Entry, err)
	}

	s2, err := spk1.ParseS2(sec.Password())
	if err != nil {
		return nil, fmt.Errorf("S2 entry %s: %w", cfg.S2Entry, err)
	}

	if cfg.S2ID != "" && spk1.S2ID(s2) != cfg.S2ID {
		clear(s2)

		return nil, ErrS2Mismatch
	}

	return s2, nil
}

// newRoot combines the user key with S2.
func newRoot(ctx context.Context, store meta.Store, cfg meta.Config, userKey []byte) (*spk1.Root, error) {
	s2, err := loadS2(ctx, store, cfg)
	if err != nil {
		return nil, err
	}
	defer clear(s2)

	return spk1.NewRoot(userKey, s2) //nolint:wrapcheck
}

// siteUserKey returns the user key a site's passwords are derived from: the
// Spectre v3 user key, or the spectre-v3-s2 one. The caller clears it.
func siteUserKey(ctx context.Context, store meta.Store, cfg meta.Config, st meta.Site, userKey []byte) ([]byte, error) {
	if st.Algorithm != spk1.PasswordAlgorithm {
		return append([]byte(nil), userKey...), nil
	}

	if store == nil {
		return nil, fmt.Errorf("%w (spectre-v3-s2 can't be used with --stateless)", ErrNoS2)
	}

	r, err := newRoot(ctx, store, cfg, userKey)
	if err != nil {
		return nil, err
	}
	defer r.Wipe()

	return r.PasswordUserKey() //nolint:wrapcheck
}

// parseAlgorithm accepts the long names and the short forms v3 and s2.
func parseAlgorithm(s string) (string, error) {
	switch strings.ToLower(s) {
	case "v3", spectre.Algorithm:
		return spectre.Algorithm, nil
	case "s2", "v3-s2", spk1.PasswordAlgorithm:
		return spk1.PasswordAlgorithm, nil
	default:
		return "", fmt.Errorf("unknown algorithm %q (want %s or %s)", s, spectre.Algorithm, spk1.PasswordAlgorithm)
	}
}

// passkeyCommands manage the records of derived passkeys.
func (a *App) passkeyCommands() *cli.Command {
	return &cli.Command{
		Name:  "passkey",
		Usage: "derived passkeys (spk1)",
		Commands: []*cli.Command{
			{Name: "list", Aliases: []string{"ls"}, Usage: "list derived passkeys", ArgsUsage: "[rp-id]", Action: a.passkeyList},
			{Name: "remove", Aliases: []string{"rm"}, Usage: "forget a derived passkey's record", ArgsUsage: "<entry>", Action: a.passkeyRemove},
		},
	}
}

func (a *App) passkeyList(ctx context.Context, cmd *cli.Command) error {
	m, done, err := a.openMeta(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	pks, err := m.Passkeys(ctx, cmd.Args().First())
	if err != nil {
		return err //nolint:wrapcheck
	}

	for _, p := range pks {
		fmt.Fprintf(a.Stdout, "%s\t%s\t%s\talg=%d\ts2-id=%s\tid=%s\n",
			p.Entry, p.RPID, p.Label(), p.Alg, p.S2ID, base64.RawURLEncoding.EncodeToString(p.CredentialID))
	}

	return nil
}

func (a *App) passkeyRemove(ctx context.Context, cmd *cli.Command) error {
	if cmd.Args().Len() != 1 {
		return errors.New("expected exactly one <entry> (see 'gopass-spectre passkey ls')")
	}

	m, done, err := a.openMeta(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	if err := m.RemovePasskey(ctx, cmd.Args().First()); err != nil {
		return err //nolint:wrapcheck
	}

	fmt.Fprintln(a.Stdout, "Removed the record. The key can still be derived from its credential ID: remove the passkey in the site's account settings too.")

	return nil
}
