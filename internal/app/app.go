// Package app is the gopass-spectre command line interface.
package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/gopasspw/gopass/pkg/clipboard"
	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
	"github.com/indeterminate-systems/gopass-spectre/internal/rules"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
	"github.com/urfave/cli/v3"
)

// Store is a gopass store that can be closed.
type Store interface {
	meta.Store
	Close(ctx context.Context) error
}

// App holds the CLI's dependencies, so tests can replace them.
type App struct {
	// OpenStore opens the gopass store.
	OpenStore func(ctx context.Context) (Store, error)
	// Prompt asks for the master secret without echoing it.
	Prompt func(ctx context.Context, prompt string) (string, error)
	// Copy puts a password on the clipboard and clears it after timeout seconds.
	Copy func(ctx context.Context, name string, content []byte, timeout int) error
	// Unclip clears the clipboard if it still holds the content with checksum.
	Unclip func(ctx context.Context, name, checksum string, force bool) error
	// AskSecret asks for the master secret in a dialog (pinentry). It is used
	// by the browser host, which has no terminal.
	AskSecret func(ctx context.Context, desc string) (string, error)
	// Confirm asks a yes/no question in a dialog (pinentry). It is used by
	// the browser host to confirm a passkey ceremony when the master secret
	// comes from a secret entry.
	Confirm func(ctx context.Context, desc string) (bool, error)
	// Forward hands a native message to gopass-jsonapi. frame is the message
	// already read; rest is the remaining input; out is the browser.
	Forward func(ctx context.Context, frame []byte, rest io.Reader, out io.Writer) error

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ErrNoUser is returned when no user name is configured.
var ErrNoUser = errors.New("no user name: pass --user, set GOPASS_SPECTRE_USER, or run 'gopass-spectre config --user NAME'")

// ErrKeyMismatch is returned when the master secret doesn't match the stored key id.
var ErrKeyMismatch = errors.New("the master secret doesn't match the one used before (key-id differs); check for a typo, or reset with 'gopass-spectre config --reset-key-id'")

const defaultPrefix = "spectre"

// Version is set at build time.
var Version = "dev"

// Command builds the root command.
func (a *App) Command() *cli.Command {
	return &cli.Command{
		Name:    "gopass-spectre",
		Version: Version + " (" + spectre.Algorithm + ")",
		Usage:   "derive Spectre/Kaster passwords from settings kept in gopass",
		Description: "Derives a site password from your user name and master secret with the Spectre v3 algorithm.\n" +
			"Per-site settings (counter, type) are read from gopass. Derived passwords are never stored.\n" +
			"The master secret is prompted for, read from stdin with --secret-stdin, or read from an opt-in gopass entry.",
		ArgsUsage: "<site>",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "prefix", Value: defaultPrefix, Sources: cli.EnvVars("GOPASS_SPECTRE_PREFIX"), Usage: "gopass folder for spectre entries"},
			&cli.StringFlag{Name: "user", Aliases: []string{"u"}, Usage: "user name (overrides config and site settings)"},
			&cli.Uint32Flag{Name: "counter", Aliases: []string{"c"}, Usage: "site counter (overrides site settings)"},
			&cli.StringFlag{Name: "type", Aliases: []string{"t"}, Usage: "result type: maximum, long, medium, short, basic, pin, name, phrase"},
			&cli.BoolFlag{Name: "login", Aliases: []string{"l"}, Usage: "derive the login name instead of the password"},
			&cli.StringFlag{Name: "answer", Aliases: []string{"a"}, Usage: "derive the security answer for this question `KEYWORD`"},
			&cli.BoolFlag{Name: "print", Aliases: []string{"p"}, Usage: "print the result instead of copying it to the clipboard"},
			&cli.IntFlag{Name: "clip-timeout", Value: 45, Sources: cli.EnvVars("GOPASS_SPECTRE_CLIP_TIMEOUT"), Usage: "seconds until the clipboard is cleared (0 disables)"},
			&cli.BoolFlag{Name: "secret-stdin", Usage: "read the master secret from the first line of stdin"},
			&cli.BoolFlag{Name: "ask", Usage: "always prompt for the master secret, even if a secret entry is configured"},
			&cli.BoolFlag{Name: "save", Usage: "save the given --counter/--type/--user as this site's settings"},
			&cli.BoolFlag{Name: "stateless", Usage: "don't read or write gopass at all (needs --user)"},
		},
		Action: a.derive,
		Commands: []*cli.Command{
			{
				Name: "get", Usage: "derive (same as without a command)", ArgsUsage: "<site>",
				Action: a.derive,
			},
			{
				Name: "set", Usage: "store a site's settings", ArgsUsage: "<site>",
				Flags: []cli.Flag{
					&cli.BoolFlag{Name: "bump", Usage: "increment the counter (rotates the password)"},
					&cli.StringFlag{Name: "login-type", Usage: "result type for --login"},
					&cli.StringFlag{Name: "username", Usage: "login name the browser fills in (\"derived\" to use the derived login, \"-\" to unset)"},
					&cli.StringFlag{Name: "algorithm", Usage: "spectre-v3 (default) or spectre-v3-s2, which also needs S2 (changes every result of the site)"},
				},
				Action: a.set,
			},
			{Name: "list", Aliases: []string{"ls"}, Usage: "list sites with settings", Action: a.list},
			{
				Name:  "jsonapi",
				Usage: "browser integration (native messaging host in front of gopass-jsonapi)",
				Commands: []*cli.Command{
					{
						Name:   "listen",
						Usage:  "serve one native message: derive logins for spectre sites, forward the rest to gopass-jsonapi",
						Action: a.listen,
					},
				},
			},
			{
				Name: "config", Usage: "show or change the configuration entry",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "secret-entry", Usage: "opt in: gopass entry whose password is the master secret (\"-\" to unset)"},
					&cli.BoolFlag{Name: "reset-key-id", Usage: "forget the stored master key fingerprint"},
					&cli.StringFlag{Name: "passkeys", Usage: "how the browser creates new passkeys once S2 is set up: derived or stored"},
				},
				Action: a.config,
			},
			a.s2Commands(),
			a.passkeyCommands(),
			{
				Name: "unclip", Hidden: true,
				Flags:  []cli.Flag{&cli.IntFlag{Name: "timeout"}, &cli.BoolFlag{Name: "force"}},
				Action: a.unclip,
			},
		},
	}
}

func (a *App) openMeta(ctx context.Context, cmd *cli.Command) (*meta.Meta, func(), error) {
	m, _, done, err := a.openStore(ctx, cmd)

	return m, done, err
}

func (a *App) openStore(ctx context.Context, cmd *cli.Command) (*meta.Meta, Store, func(), error) {
	st, err := a.OpenStore(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("opening gopass: %w", err)
	}

	return meta.New(st, cmd.String("prefix")), st, func() { _ = st.Close(ctx) }, nil
}

func siteArg(cmd *cli.Command) (string, error) {
	if cmd.Args().Len() != 1 {
		return "", errors.New("expected exactly one <site>")
	}

	return spectre.NormalizeSite(cmd.Args().First()), nil
}

type request struct {
	site    string
	user    string
	counter uint32
	typ     spectre.Type
	purpose spectre.Purpose
	context string
}

func (a *App) derive(ctx context.Context, cmd *cli.Command) error {
	site, err := siteArg(cmd)
	if err != nil {
		return err
	}

	var (
		m     *meta.Meta
		store Store
		cfg   meta.Config
		st    = meta.DefaultSite()
		done  = func() {}
	)

	if !cmd.Bool("stateless") {
		if m, store, done, err = a.openStore(ctx, cmd); err != nil {
			return err
		}

		if cfg, err = m.Config(ctx); err != nil {
			done()

			return err
		}

		if st, _, err = m.Site(ctx, site); err != nil {
			done()

			return err
		}
	}
	defer done()

	req, err := buildRequest(cmd, site, cfg, st)
	if err != nil {
		return err
	}

	secret, err := a.secret(ctx, cmd, store, cfg)
	if err != nil {
		return err
	}

	userKey, err := spectre.UserKey(req.user, secret)
	if err != nil {
		return err
	}
	defer clear(userKey)

	if err := a.checkKeyID(ctx, m, cfg, req.user, userKey); err != nil {
		return err
	}

	siteKey, err := siteUserKey(ctx, store, cfg, st, userKey)
	if err != nil {
		return err
	}
	defer clear(siteKey)

	result, err := spectre.Password(siteKey, req.site, req.counter, req.purpose, req.context, req.typ)
	if err != nil {
		return err
	}

	if req.purpose == spectre.Authentication {
		a.adviseRules(ctx, siteKey, req, result)
	}

	if cmd.Bool("save") && m != nil {
		if cmd.IsSet("counter") {
			st.Counter = req.counter
		}

		if cmd.IsSet("type") && req.purpose == spectre.Authentication {
			st.Type = req.typ
		}

		if cmd.IsSet("user") && cmd.String("user") != cfg.User {
			st.User = cmd.String("user")
		}

		if err := m.SaveSite(ctx, site, st); err != nil {
			return err
		}
	}

	if cmd.Bool("print") {
		_, err := fmt.Fprintln(a.Stdout, result)

		return err //nolint:wrapcheck
	}

	label := cmd.String("prefix") + "/" + site

	return a.Copy(ctx, label, []byte(result), cmd.Int("clip-timeout"))
}

func buildRequest(cmd *cli.Command, site string, cfg meta.Config, st meta.Site) (request, error) {
	req := request{site: site, counter: st.Counter, typ: st.Type, purpose: spectre.Authentication}

	switch {
	case cmd.String("user") != "":
		req.user = cmd.String("user")
	case st.User != "":
		req.user = st.User
	case cfg.User != "":
		req.user = cfg.User
	default:
		req.user = os.Getenv("GOPASS_SPECTRE_USER")
	}

	if req.user == "" {
		return req, ErrNoUser
	}

	if cmd.Bool("login") && cmd.String("answer") != "" {
		return req, errors.New("--login and --answer can't be combined")
	}

	switch {
	case cmd.Bool("login"):
		req.purpose, req.typ = spectre.Identification, st.LoginType
	case cmd.String("answer") != "":
		req.purpose, req.typ, req.context = spectre.Recovery, spectre.Phrase, cmd.String("answer")
	}

	if cmd.IsSet("counter") {
		req.counter = cmd.Uint32("counter")
	}

	if t := cmd.String("type"); t != "" {
		typ, err := spectre.ParseType(t)
		if err != nil {
			return req, err
		}

		req.typ = typ
	}

	return req, nil
}

func (a *App) secret(ctx context.Context, cmd *cli.Command, st Store, cfg meta.Config) (string, error) {
	if cmd.Bool("secret-stdin") {
		line, err := bufio.NewReader(a.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("reading master secret from stdin: %w", err)
		}

		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return "", errors.New("empty master secret on stdin")
		}

		return line, nil
	}

	if cfg.SecretEntry != "" && st != nil && !cmd.Bool("ask") {
		sec, err := st.Get(ctx, cfg.SecretEntry, "latest")
		if err != nil {
			return "", fmt.Errorf("reading master secret entry %s: %w", cfg.SecretEntry, err)
		}

		if sec.Password() == "" {
			return "", fmt.Errorf("master secret entry %s has an empty password", cfg.SecretEntry)
		}

		return sec.Password(), nil
	}

	s, err := a.Prompt(ctx, "Master secret")
	if err != nil {
		return "", err
	}

	if s == "" {
		return "", errors.New("empty master secret")
	}

	return s, nil
}

// checkKeyID compares the user key with the stored fingerprint, and stores
// one on first use. It only applies to the configured user name.
func (a *App) checkKeyID(ctx context.Context, m *meta.Meta, cfg meta.Config, user string, userKey []byte) error {
	if m == nil || cfg.User == "" || user != cfg.User {
		return nil
	}

	id := spectre.KeyID(userKey)

	if cfg.KeyID == "" {
		cfg.KeyID = id
		if err := m.SaveConfig(ctx, cfg); err != nil {
			return err
		}

		fmt.Fprintln(a.Stderr, "Saved a fingerprint of your master key, so a mistyped master secret is caught next time.")

		return nil
	}

	if cfg.KeyID != id {
		return ErrKeyMismatch
	}

	return nil
}

func (a *App) adviseRules(ctx context.Context, userKey []byte, req request, result string) {
	rule, ok := rules.Lookup(ctx, req.site)
	if !ok {
		return
	}

	problems := rules.Check(rule, result)
	if len(problems) == 0 {
		return
	}

	fmt.Fprintf(a.Stderr, "Warning: %s's password rules may reject this %s password: %s.\n",
		req.site, req.typ, strings.Join(problems, "; "))

	for _, t := range spectre.Types() {
		if t == req.typ || t == spectre.Name || t == spectre.Phrase {
			continue
		}

		pw, err := spectre.Password(userKey, req.site, req.counter, req.purpose, req.context, t)
		if err != nil || len(rules.Check(rule, pw)) > 0 {
			continue
		}

		fmt.Fprintf(a.Stderr, "Type %q fits the rules: gopass-spectre set %s --type %s\n", t, req.site, t)

		return
	}

	fmt.Fprintln(a.Stderr, "No type fits the rules at this counter. Try 'gopass-spectre set "+req.site+" --bump'.")
}

func (a *App) set(ctx context.Context, cmd *cli.Command) error {
	site, err := siteArg(cmd)
	if err != nil {
		return err
	}

	m, done, err := a.openMeta(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	st, _, err := m.Site(ctx, site)
	if err != nil {
		return err
	}

	if cmd.IsSet("counter") {
		st.Counter = cmd.Uint32("counter")
	}

	if cmd.Bool("bump") {
		st.Counter++
	}

	if t := cmd.String("type"); t != "" {
		if st.Type, err = spectre.ParseType(t); err != nil {
			return err
		}
	}

	if t := cmd.String("login-type"); t != "" {
		if st.LoginType, err = spectre.ParseType(t); err != nil {
			return err
		}
	}

	if cmd.IsSet("user") {
		st.User = cmd.String("user")
	}

	if cmd.IsSet("username") {
		st.Login = cmd.String("username")
		if st.Login == "-" {
			st.Login = ""
		}
	}

	if cmd.IsSet("algorithm") {
		if st.Algorithm, err = parseAlgorithm(cmd.String("algorithm")); err != nil {
			return err
		}

		if st.Algorithm == spk1.PasswordAlgorithm {
			cfg, err := m.Config(ctx)
			if err != nil {
				return err
			}

			if cfg.S2Entry == "" {
				return ErrNoS2
			}
		}
	}

	if err := m.SaveSite(ctx, site, st); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "%s: counter %d, type %s, login type %s%s\n", site, st.Counter, st.Type, st.LoginType, userNote(st))

	if cmd.IsSet("algorithm") {
		fmt.Fprintf(a.Stdout, "%s: algorithm %s\n", site, st.Algorithm)
	}

	return nil
}

func userNote(st meta.Site) string {
	var b strings.Builder

	if st.Login != "" {
		b.WriteString(", username " + st.Login)
	}

	if st.User != "" {
		b.WriteString(", spectre user " + st.User)
	}

	if st.Algorithm == spk1.PasswordAlgorithm {
		b.WriteString(", algorithm " + st.Algorithm)
	}

	return b.String()
}

func (a *App) list(ctx context.Context, cmd *cli.Command) error {
	m, done, err := a.openMeta(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	sites, err := m.Sites(ctx)
	if err != nil {
		return err
	}

	for _, s := range sites {
		st, _, err := m.Site(ctx, s)
		if err != nil {
			fmt.Fprintf(a.Stdout, "%s: %v\n", s, err)

			continue
		}

		fmt.Fprintf(a.Stdout, "%s\tcounter=%d\ttype=%s\tlogin-type=%s%s\n", s, st.Counter, st.Type, st.LoginType, userNote(st))
	}

	return nil
}

func (a *App) config(ctx context.Context, cmd *cli.Command) error {
	m, done, err := a.openMeta(ctx, cmd)
	if err != nil {
		return err
	}
	defer done()

	cfg, err := m.Config(ctx)
	if err != nil {
		return err
	}

	changed := false

	if cmd.IsSet("user") {
		if cmd.String("user") != cfg.User {
			cfg.KeyID = "" // the fingerprint depends on the user name
		}

		cfg.User, changed = cmd.String("user"), true
	}

	if cmd.IsSet("secret-entry") {
		cfg.SecretEntry, changed = cmd.String("secret-entry"), true
		if cfg.SecretEntry == "-" {
			cfg.SecretEntry = ""
		}
	}

	if cmd.Bool("reset-key-id") {
		cfg.KeyID, changed = "", true
	}

	if cmd.IsSet("passkeys") {
		switch v := cmd.String("passkeys"); v {
		case meta.PasskeysDerived, meta.PasskeysStored:
			cfg.Passkeys, changed = v, true
		default:
			return fmt.Errorf("--passkeys must be %s or %s", meta.PasskeysDerived, meta.PasskeysStored)
		}
	}

	if changed {
		if err := m.SaveConfig(ctx, cfg); err != nil {
			return err
		}
	}

	fmt.Fprintf(a.Stdout, "user: %s\nsecret-entry: %s\nkey-id: %s\ns2-entry: %s\ns2-id: %s\npasskeys: %s\n",
		orNone(cfg.User), orNone(cfg.SecretEntry), orNone(cfg.KeyID), orNone(cfg.S2Entry), orNone(cfg.S2ID), passkeyMode(cfg))

	return nil
}

func passkeyMode(cfg meta.Config) string {
	if cfg.DerivePasskeys() {
		return meta.PasskeysDerived
	}

	if cfg.S2Entry == "" {
		return meta.PasskeysStored + " (no S2)"
	}

	return meta.PasskeysStored
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}

	return s
}

// unclip is started in the background by gopass's clipboard package.
func (a *App) unclip(ctx context.Context, cmd *cli.Command) error {
	time.Sleep(time.Duration(cmd.Int("timeout")) * time.Second)

	return a.Unclip(ctx, os.Getenv("GOPASS_UNCLIP_NAME"), os.Getenv("GOPASS_UNCLIP_CHECKSUM"), cmd.Bool("force"))
}

// Default returns an App wired to the real gopass store, terminal and clipboard.
func Default(open func(ctx context.Context) (Store, error), prompt func(ctx context.Context, p string) (string, error)) *App {
	return &App{
		OpenStore: open,
		Prompt:    prompt,
		Copy:      clipboard.CopyTo,
		Unclip:    clipboard.Clear,
		AskSecret: pinentrySecret,
		Confirm:   pinentryConfirm,
		Forward:   forwardToJSONAPI,
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
	}
}
