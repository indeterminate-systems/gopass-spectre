package spectre

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/net/idna"
)

// Algorithm names the derivation scheme implemented here. Any change to the
// output of this package must come with a new Algorithm value. Stored site
// metadata records it, so that old entries keep deriving the old passwords.
const Algorithm = "spectre-v3"

const (
	scryptN      = 32768
	scryptR      = 8
	scryptP      = 2
	userKeyBytes = 64
)

// ErrBadInput is returned for inputs the algorithm cannot handle.
var ErrBadInput = errors.New("spectre: bad input")

// Purpose is the key purpose (Kaster calls it the scope).
type Purpose int

// Key purposes.
const (
	Authentication Purpose = iota // a password
	Identification                // a login name
	Recovery                      // a security answer
)

func (p Purpose) String() string {
	switch p {
	case Authentication:
		return "authentication"
	case Identification:
		return "identification"
	case Recovery:
		return "recovery"
	default:
		return fmt.Sprintf("Purpose(%d)", int(p))
	}
}

func (p Purpose) scope() (string, error) {
	switch p {
	case Authentication:
		return "com.lyndir.masterpassword", nil
	case Identification:
		return "com.lyndir.masterpassword.login", nil
	case Recovery:
		return "com.lyndir.masterpassword.answer", nil
	default:
		return "", fmt.Errorf("%w: unknown purpose %d", ErrBadInput, int(p))
	}
}

// ParsePurpose parses a purpose name. Kaster's scope names are accepted too.
func ParsePurpose(s string) (Purpose, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "authentication", "auth", "a", "password":
		return Authentication, nil
	case "identification", "ident", "i", "login":
		return Identification, nil
	case "recovery", "r", "answer":
		return Recovery, nil
	default:
		return 0, fmt.Errorf("%w: unknown purpose %q (authentication, identification, recovery)", ErrBadInput, s)
	}
}

// UserKey derives the user key from the user name and master secret. It is
// slow on purpose (scrypt). Keep the result in memory only.
func UserKey(userName, secret string) ([]byte, error) {
	scope, _ := Authentication.scope()

	salt := make([]byte, 0, len(scope)+4+len(userName))
	salt = append(salt, scope...)
	salt = binary.BigEndian.AppendUint32(salt, uint32(len(userName))) //nolint:gosec
	salt = append(salt, userName...)

	key, err := scrypt.Key([]byte(secret), salt, scryptN, scryptR, scryptP, userKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("spectre: scrypt: %w", err)
	}

	return key, nil
}

// KeyID is a fingerprint of the user key (SHA-256, hex). It lets the CLI notice
// a mistyped master secret without storing anything that reveals the key.
func KeyID(userKey []byte) string {
	sum := sha256.Sum256(userKey)

	return hex.EncodeToString(sum[:])
}

// NormalizeSite turns internationalised site names into their ASCII
// (punycode) form, so that gopass-spectre, Kaster and Spectre agree on them.
// ASCII names are returned unchanged, including their case.
func NormalizeSite(site string) string {
	ascii := true

	for i := range len(site) {
		if site[i] >= 0x80 {
			ascii = false

			break
		}
	}

	if ascii {
		return site
	}

	out, err := idna.Punycode.ToASCII(site)
	if err != nil {
		return site
	}

	return out
}

// SiteKey derives the site key. keyContext is optional (empty means none).
// The site name is used as given; call NormalizeSite first.
func SiteKey(userKey []byte, site string, counter uint32, purpose Purpose, keyContext string) ([]byte, error) {
	if len(userKey) != userKeyBytes {
		return nil, fmt.Errorf("%w: user key must be %d bytes", ErrBadInput, userKeyBytes)
	}

	scope, err := purpose.scope()
	if err != nil {
		return nil, err
	}

	salt := make([]byte, 0, len(scope)+4+len(site)+4+4+len(keyContext))
	salt = append(salt, scope...)
	salt = binary.BigEndian.AppendUint32(salt, uint32(len(site))) //nolint:gosec
	salt = append(salt, site...)
	salt = binary.BigEndian.AppendUint32(salt, counter)

	if keyContext != "" {
		salt = binary.BigEndian.AppendUint32(salt, uint32(len(keyContext))) //nolint:gosec
		salt = append(salt, keyContext...)
	}

	mac := hmac.New(sha256.New, userKey)
	mac.Write(salt)

	return mac.Sum(nil), nil
}

// Password derives a site result. site is normalised with NormalizeSite.
func Password(userKey []byte, site string, counter uint32, purpose Purpose, keyContext string, typ Type) (string, error) {
	templates, err := typ.templates()
	if err != nil {
		return "", err
	}

	siteKey, err := SiteKey(userKey, NormalizeSite(site), counter, purpose, keyContext)
	if err != nil {
		return "", err
	}

	tmpl := templates[int(siteKey[0])%len(templates)]
	if len(tmpl)+1 > len(siteKey) {
		return "", fmt.Errorf("%w: template too long", ErrBadInput)
	}

	var b strings.Builder

	b.Grow(len(tmpl))

	for i := range len(tmpl) {
		chars, ok := characterClasses[tmpl[i]]
		if !ok {
			return "", fmt.Errorf("%w: unknown template class %q", ErrBadInput, tmpl[i])
		}

		b.WriteByte(chars[int(siteKey[i+1])%len(chars)])
	}

	return b.String(), nil
}
