// Package meta reads and writes gopass-spectre's metadata entries in a gopass
// store. Entries hold settings only. Derived passwords are never stored.
package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
)

// Store is the part of the gopass API this package needs.
type Store interface {
	List(ctx context.Context) ([]string, error)
	Get(ctx context.Context, name, revision string) (gopass.Secret, error)
	Set(ctx context.Context, name string, sec gopass.Byter) error
}

// ErrBadSite is returned for site names that can't be used as an entry name.
var ErrBadSite = errors.New("bad site name")

// Keys used in the entries.
const (
	keyAlgorithm = "algorithm"
	keyCounter   = "counter"
	keyType      = "type"
	keyLoginType = "login-type"
	keyUser      = "user"
	// keySiteUser is the Spectre user name override in a site entry. It is not
	// called "user", because gopass-jsonapi shows "login", "username", "user"
	// or "email" as the site's login name.
	keySiteUser = "spectre-user"
	// keyLogin is the site's login name, as gopass-jsonapi reads it.
	keyLogin       = "login"
	keySecretEntry = "secret-entry"
	keyKeyID       = "key-id"
	keyS2Entry     = "s2-entry"
	keyS2ID        = "s2-id"
	keyPasskeys    = "passkeys"
)

// Passkey modes of the configuration.
const (
	// PasskeysDerived creates new passkeys with spk1 (the default once S2 is set up).
	PasskeysDerived = "derived"
	// PasskeysStored leaves new passkeys to gopass, which stores their keys.
	PasskeysStored = "stored"
)

// SupportedAlgorithm reports whether a site entry's algorithm is known.
func SupportedAlgorithm(a string) bool {
	return a == spectre.Algorithm || a == spk1.PasswordAlgorithm
}

// Site is the per-site metadata.
type Site struct {
	Algorithm string
	Counter   uint32
	Type      spectre.Type
	LoginType spectre.Type
	// User overrides the configured Spectre user name for this site. Usually empty.
	User string
	// Login is the login name for the site, sent to the browser on autofill.
	// LoginDerived means it is derived (identification purpose) instead.
	Login string
}

// LoginDerived as a site's Login means the login name is derived.
const LoginDerived = "derived"

// DefaultSite returns the defaults Kaster uses: counter 1, type maximum.
func DefaultSite() Site {
	return Site{Algorithm: spectre.Algorithm, Counter: 1, Type: spectre.Maximum, LoginType: spectre.Name}
}

// Config is the global configuration entry.
type Config struct {
	User string
	// SecretEntry is an opt-in gopass entry holding the master secret.
	SecretEntry string
	// KeyID is the fingerprint of the user key, to catch typos.
	KeyID string
	// S2Entry is the gopass entry holding the second secret (hex).
	S2Entry string
	// S2ID is the fingerprint of S2, to catch a wrong one.
	S2ID string
	// Passkeys is PasskeysDerived or PasskeysStored. Empty means derived
	// when S2 is set up, stored otherwise.
	Passkeys string
}

// DerivePasskeys reports whether new passkeys are derived.
func (c Config) DerivePasskeys() bool {
	return c.S2Entry != "" && c.Passkeys != PasskeysStored
}

// Meta reads and writes entries below a prefix.
type Meta struct {
	store  Store
	prefix string
}

// New returns a Meta for entries below prefix (e.g. "spectre").
func New(store Store, prefix string) *Meta {
	return &Meta{store: store, prefix: strings.Trim(prefix, "/")}
}

func (m *Meta) configName() string { return m.prefix + "/config" }

func (m *Meta) siteName(site string) (string, error) {
	if strings.TrimSpace(site) == "" || strings.Contains(site, "/") || site == "." || site == ".." ||
		strings.ContainsAny(site, "\x00\n\r") {
		return "", fmt.Errorf("%w: %q", ErrBadSite, site)
	}

	return m.prefix + "/sites/" + site, nil
}

func (m *Meta) get(ctx context.Context, name string) (gopass.Secret, bool, error) {
	entries, err := m.store.List(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("listing store: %w", err)
	}

	if !slices.Contains(entries, name) {
		return nil, false, nil
	}

	sec, err := m.store.Get(ctx, name, "latest")
	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", name, err)
	}

	return sec, true, nil
}

// Site reads the metadata for site. found is false if there is no entry.
func (m *Meta) Site(ctx context.Context, site string) (Site, bool, error) {
	name, err := m.siteName(site)
	if err != nil {
		return Site{}, false, err
	}

	sec, found, err := m.get(ctx, name)
	if err != nil || !found {
		return DefaultSite(), false, err
	}

	s := DefaultSite()

	if v, ok := sec.Get(keyAlgorithm); ok {
		if !SupportedAlgorithm(v) {
			return Site{}, true, fmt.Errorf("%s: algorithm %q is not supported by this version (want %q or %q)",
				name, v, spectre.Algorithm, spk1.PasswordAlgorithm)
		}

		s.Algorithm = v
	}

	if v, ok := sec.Get(keyCounter); ok {
		c, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if err != nil {
			return Site{}, true, fmt.Errorf("%s: bad counter %q: %w", name, v, err)
		}

		s.Counter = uint32(c)
	}

	if v, ok := sec.Get(keyType); ok {
		if s.Type, err = spectre.ParseType(v); err != nil {
			return Site{}, true, fmt.Errorf("%s: %w", name, err)
		}
	}

	if v, ok := sec.Get(keyLoginType); ok {
		if s.LoginType, err = spectre.ParseType(v); err != nil {
			return Site{}, true, fmt.Errorf("%s: %w", name, err)
		}
	}

	if v, ok := sec.Get(keySiteUser); ok {
		s.User = v
	}

	if v, ok := sec.Get(keyLogin); ok {
		s.Login = v
	}

	return s, true, nil
}

// SaveSite writes the metadata for site.
func (m *Meta) SaveSite(ctx context.Context, site string, s Site) error {
	name, err := m.siteName(site)
	if err != nil {
		return err
	}

	if s.Algorithm == "" {
		s.Algorithm = spectre.Algorithm
	}

	if !SupportedAlgorithm(s.Algorithm) {
		return fmt.Errorf("%s: unsupported algorithm %q", name, s.Algorithm)
	}

	sec := secrets.NewAKV()
	_ = sec.Set(keyAlgorithm, s.Algorithm)
	_ = sec.Set(keyCounter, strconv.FormatUint(uint64(s.Counter), 10))
	_ = sec.Set(keyType, s.Type.String())
	_ = sec.Set(keyLoginType, s.LoginType.String())

	if s.User != "" {
		_ = sec.Set(keySiteUser, s.User)
	}

	if s.Login != "" {
		_ = sec.Set(keyLogin, s.Login)
	}

	if err := m.store.Set(ctx, name, sec); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}

	return nil
}

// SetRaw sets one key of a site entry as given. It is meant for tests and
// repairs.
func (m *Meta) SetRaw(ctx context.Context, site, key, value string) error {
	name, err := m.siteName(site)
	if err != nil {
		return err
	}

	sec, found, err := m.get(ctx, name)
	if err != nil {
		return err
	}

	if !found {
		sec = secrets.NewAKV()
	}

	if err := sec.Set(key, value); err != nil {
		return fmt.Errorf("setting %s: %w", key, err)
	}

	return m.store.Set(ctx, name, sec) //nolint:wrapcheck
}

// SiteOfEntry returns the site name for a gopass entry name below this
// prefix's sites folder.
func (m *Meta) SiteOfEntry(name string) (string, bool) {
	s, ok := strings.CutPrefix(strings.Trim(name, "/"), m.prefix+"/sites/")
	if !ok || s == "" || strings.Contains(s, "/") {
		return "", false
	}

	return s, true
}

// Sites lists the sites that have metadata, sorted.
func (m *Meta) Sites(ctx context.Context) ([]string, error) {
	entries, err := m.store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing store: %w", err)
	}

	pfx := m.prefix + "/sites/"

	var out []string

	for _, e := range entries {
		if s, ok := strings.CutPrefix(e, pfx); ok && !strings.Contains(s, "/") {
			out = append(out, s)
		}
	}

	slices.Sort(out)

	return out, nil
}

// Config reads the configuration entry. A missing entry is an empty config.
func (m *Meta) Config(ctx context.Context) (Config, error) {
	sec, found, err := m.get(ctx, m.configName())
	if err != nil || !found {
		return Config{}, err
	}

	var c Config

	c.User, _ = sec.Get(keyUser)
	c.SecretEntry, _ = sec.Get(keySecretEntry)
	c.KeyID, _ = sec.Get(keyKeyID)
	c.S2Entry, _ = sec.Get(keyS2Entry)
	c.S2ID, _ = sec.Get(keyS2ID)
	c.Passkeys, _ = sec.Get(keyPasskeys)

	return c, nil
}

// SaveConfig writes the configuration entry.
func (m *Meta) SaveConfig(ctx context.Context, c Config) error {
	sec := secrets.NewAKV()

	for k, v := range map[string]string{
		keyUser: c.User, keySecretEntry: c.SecretEntry, keyKeyID: c.KeyID,
		keyS2Entry: c.S2Entry, keyS2ID: c.S2ID, keyPasskeys: c.Passkeys,
	} {
		if v != "" {
			_ = sec.Set(k, v)
		}
	}

	if err := m.store.Set(ctx, m.configName(), sec); err != nil {
		return fmt.Errorf("writing %s: %w", m.configName(), err)
	}

	return nil
}
