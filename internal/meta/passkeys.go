package meta

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
)

// Passkey record keys. A record holds no key: spk1 derives it.
const (
	keyScheme       = "scheme"
	keyRPID         = "rp-id"
	keyCredentialID = "credential-id"
	keyUserHandle   = "user-handle"
	keyUserName     = "user-name"
	keyDisplayName  = "display-name"
	keyAlg          = "alg"
	keyCreated      = "created"
)

// ErrNotFound is returned when there is no such passkey record.
var ErrNotFound = errors.New("not found")

// Remover is implemented by stores that can delete entries.
type Remover interface {
	Remove(ctx context.Context, name string) error
}

// Passkey is the bookkeeping record of a derived passkey.
type Passkey struct {
	// Entry is the gopass entry name of the record.
	Entry        string
	RPID         string
	CredentialID []byte
	UserHandle   []byte
	UserName     string
	DisplayName  string
	Alg          int
	S2ID         string
	Created      time.Time
}

// Label is a short description for pickers and listings.
func (p Passkey) Label() string {
	name := p.UserName
	if p.DisplayName != "" && p.DisplayName != p.UserName {
		name = p.DisplayName + " (" + p.UserName + ")"
	}

	if name == "" {
		name = "account " + base64.RawURLEncoding.EncodeToString(p.CredentialID)[:8]
	}

	return name
}

func (m *Meta) passkeyFolder(rpID string) (string, error) {
	if rpID == "" || strings.ContainsAny(rpID, "/\x00\n\r") || rpID == "." || rpID == ".." {
		return "", fmt.Errorf("%w: bad RP ID %q", ErrBadSite, rpID)
	}

	return m.prefix + "/passkeys/" + rpID + "/", nil
}

// entryWord turns an account name into one safe path element.
func entryWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return '_'
		}

		return r
	}, strings.TrimSpace(s))

	if s == "" || s == "." || s == ".." {
		return ""
	}

	if len(s) > 64 {
		s = s[:64]
	}

	return s
}

// SavePasskey writes a new record and returns its entry name. An existing
// record is never overwritten: a new name is chosen instead.
func (m *Meta) SavePasskey(ctx context.Context, p Passkey) (string, error) {
	folder, err := m.passkeyFolder(p.RPID)
	if err != nil {
		return "", err
	}

	entries, err := m.store.List(ctx)
	if err != nil {
		return "", fmt.Errorf("listing store: %w", err)
	}

	base := entryWord(p.UserName)
	if base == "" {
		base = base64.RawURLEncoding.EncodeToString(p.CredentialID)[:12]
	}

	name := folder + base
	for i := 2; slices.Contains(entries, name); i++ {
		name = folder + base + "-" + strconv.Itoa(i)
	}

	sec := secrets.NewAKV()
	_ = sec.Set(keyScheme, spk1.Scheme)
	_ = sec.Set(keyRPID, p.RPID)
	_ = sec.Set(keyCredentialID, base64.RawURLEncoding.EncodeToString(p.CredentialID))
	_ = sec.Set(keyUserHandle, base64.RawURLEncoding.EncodeToString(p.UserHandle))
	_ = sec.Set(keyAlg, strconv.Itoa(p.Alg))
	_ = sec.Set(keyS2ID, p.S2ID)
	_ = sec.Set(keyCreated, p.Created.UTC().Format(time.RFC3339))

	if p.UserName != "" {
		_ = sec.Set(keyUserName, p.UserName)
	}

	if p.DisplayName != "" {
		_ = sec.Set(keyDisplayName, p.DisplayName)
	}

	if err := m.store.Set(ctx, name, sec); err != nil {
		return "", fmt.Errorf("writing %s: %w", name, err)
	}

	return name, nil
}

// Passkeys returns the records for an RP ID, or for all RPs if rpID is "".
// Entries that can't be read or aren't spk1 records are skipped.
func (m *Meta) Passkeys(ctx context.Context, rpID string) ([]Passkey, error) {
	prefix := m.prefix + "/passkeys/"

	if rpID != "" {
		var err error
		if prefix, err = m.passkeyFolder(rpID); err != nil {
			return nil, err
		}
	}

	entries, err := m.store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing store: %w", err)
	}

	var out []Passkey

	for _, e := range entries {
		rest, ok := strings.CutPrefix(e, prefix)
		if !ok || rest == "" {
			continue
		}

		if strings.Count(rest, "/") > map[bool]int{true: 0, false: 1}[rpID != ""] {
			continue
		}

		p, err := m.readPasskey(ctx, e)
		if err != nil {
			continue
		}

		out = append(out, p)
	}

	return out, nil
}

func (m *Meta) readPasskey(ctx context.Context, name string) (Passkey, error) {
	sec, err := m.store.Get(ctx, name, "latest")
	if err != nil {
		return Passkey{}, fmt.Errorf("reading %s: %w", name, err)
	}

	if v, _ := sec.Get(keyScheme); v != spk1.Scheme {
		return Passkey{}, fmt.Errorf("%s: not an %s record", name, spk1.Scheme)
	}

	p := Passkey{Entry: name}
	p.RPID, _ = sec.Get(keyRPID)
	p.UserName, _ = sec.Get(keyUserName)
	p.DisplayName, _ = sec.Get(keyDisplayName)
	p.S2ID, _ = sec.Get(keyS2ID)

	v, _ := sec.Get(keyCredentialID)
	if p.CredentialID, err = base64.RawURLEncoding.DecodeString(v); err != nil || !spk1.LooksLikeCredentialID(p.CredentialID) {
		return Passkey{}, fmt.Errorf("%s: bad credential id", name)
	}

	v, _ = sec.Get(keyUserHandle)
	if p.UserHandle, err = base64.RawURLEncoding.DecodeString(v); err != nil {
		return Passkey{}, fmt.Errorf("%s: bad user handle", name)
	}

	v, _ = sec.Get(keyAlg)
	if p.Alg, err = strconv.Atoi(v); err != nil || !spk1.Supported(p.Alg) {
		return Passkey{}, fmt.Errorf("%s: bad alg %q", name, v)
	}

	if v, ok := sec.Get(keyCreated); ok {
		p.Created, _ = time.Parse(time.RFC3339, v)
	}

	return p, nil
}

// RemovePasskey deletes a record by entry name.
func (m *Meta) RemovePasskey(ctx context.Context, entry string) error {
	if !strings.HasPrefix(entry, m.prefix+"/passkeys/") {
		return fmt.Errorf("%w: %s is not a passkey record", ErrNotFound, entry)
	}

	if _, err := m.readPasskey(ctx, entry); err != nil {
		return fmt.Errorf("%w: %v", ErrNotFound, err) //nolint:errorlint
	}

	r, ok := m.store.(Remover)
	if !ok {
		return errors.New("this store can't remove entries")
	}

	if err := r.Remove(ctx, entry); err != nil {
		return fmt.Errorf("removing %s: %w", entry, err)
	}

	return nil
}
