// Package spk1 derives passkeys from a Spectre user key and a second secret
// (S2), as specified in "Derived passkeys spec (spk1)". It also derives the
// user key of the spectre-v3-s2 password scheme.
//
// The byte layout is frozen: testdata/spk1-vectors.json pins it, and any
// change is a new scheme with a new version byte.
package spk1

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	// Scheme is the name of this scheme, as recorded in gopass entries.
	Scheme = "spk1"
	// Version is the first byte of every spk1 credential ID.
	Version byte = 0x01
	// S2Size is the length of the second secret in bytes.
	S2Size = 32
	// NonceSize is the length of the random part of a credential ID.
	NonceSize = 16
	// CredentialIDSize is the length of a credential ID: version, nonce, tag.
	CredentialIDSize = 1 + NonceSize + tagSize

	// PasswordAlgorithm is the password scheme that mixes S2 into Spectre v3.
	PasswordAlgorithm = "spectre-v3-s2"

	tagSize      = 16
	userKeySize  = 64
	labelCredID  = "spk1/credential-id"
	labelKey     = "spk1/key"
	labelS2ID    = "spk1 s2-id"
	labelPWKey   = "spectre-v3-s2/user-key"
	algES256     = -7
	algEdDSA     = -8
	p256KeyBytes = 48
)

// Errors.
var (
	ErrBadInput     = errors.New("spk1: bad input")
	ErrNotOurs      = errors.New("spk1: not a credential ID of this key")
	ErrUnsupported  = errors.New("spk1: unsupported algorithm")
	p256OrderMinus1 = new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))
)

// S2ID is a short fingerprint of S2, kept in the config to catch a wrong S2.
func S2ID(s2 []byte) string {
	sum := sha256.Sum256(append([]byte(labelS2ID), s2...))

	return hex.EncodeToString(sum[:4])
}

// ParseS2 decodes S2 from hex (whitespace around it is ignored).
func ParseS2(s string) ([]byte, error) {
	b, err := hex.DecodeString(trimSpace(s))
	if err != nil || len(b) != S2Size {
		return nil, fmt.Errorf("%w: S2 must be %d bytes of hex", ErrBadInput, S2Size)
	}

	return b, nil
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\n' || s[start] == '\r' || s[start] == '\t') {
		start++
	}

	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\r' || s[end-1] == '\t') {
		end--
	}

	return s[start:end]
}

// Root is the combination of both secrets. Every passkey is derived from it.
type Root struct {
	prk []byte
}

// NewRoot combines a Spectre v3 user key (64 bytes) and S2 (32 bytes).
func NewRoot(userKey, s2 []byte) (*Root, error) {
	if len(userKey) != userKeySize || len(s2) != S2Size {
		return nil, fmt.Errorf("%w: user key must be %d bytes and S2 %d bytes", ErrBadInput, userKeySize, S2Size)
	}

	prk, err := hkdf.Extract(sha256.New, userKey, s2)
	if err != nil {
		return nil, fmt.Errorf("spk1: %w", err)
	}

	return &Root{prk: prk}, nil
}

// Wipe overwrites the root key. The Root can't be used afterwards.
func (r *Root) Wipe() {
	clear(r.prk)
	r.prk = nil
}

func (r *Root) expand(info []byte, n int) ([]byte, error) {
	if r.prk == nil {
		return nil, fmt.Errorf("%w: root was wiped", ErrBadInput)
	}

	out, err := hkdf.Expand(sha256.New, r.prk, string(info), n)
	if err != nil {
		return nil, fmt.Errorf("spk1: %w", err)
	}

	return out, nil
}

func rpHash(rpID string) []byte {
	h := sha256.Sum256([]byte(rpID))

	return h[:]
}

func (r *Root) tag(rpID string, alg int, nonce []byte) ([]byte, error) {
	kid, err := r.expand([]byte(labelCredID), 32)
	if err != nil {
		return nil, err
	}
	defer clear(kid)

	mac := hmac.New(sha256.New, kid)
	mac.Write(rpHash(rpID))
	mac.Write(binary.BigEndian.AppendUint16(nil, uint16(int16(alg)))) //nolint:gosec // the COSE id as uint16, as specified
	mac.Write(nonce)

	return mac.Sum(nil)[:tagSize], nil
}

// CredentialID returns the credential ID of the passkey with a nonce and
// algorithm at an RP. The algorithm is bound into the tag, so a credential ID
// alone tells which key to derive.
func (r *Root) CredentialID(rpID string, nonce []byte, alg int) ([]byte, error) {
	if len(nonce) != NonceSize || rpID == "" {
		return nil, fmt.Errorf("%w: nonce must be %d bytes and the RP ID set", ErrBadInput, NonceSize)
	}

	if !Supported(alg) {
		return nil, fmt.Errorf("%w: %d", ErrUnsupported, alg)
	}

	tag, err := r.tag(rpID, alg, nonce)
	if err != nil {
		return nil, err
	}

	id := make([]byte, 0, CredentialIDSize)
	id = append(id, Version)
	id = append(id, nonce...)

	return append(id, tag...), nil
}

// NewCredentialID makes a credential ID with a fresh nonce from rand.
func (r *Root) NewCredentialID(rpID string, alg int, rand io.Reader) ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand, nonce); err != nil {
		return nil, fmt.Errorf("spk1: reading randomness: %w", err)
	}

	return r.CredentialID(rpID, nonce, alg)
}

// LooksLikeCredentialID reports whether id has the shape of an spk1 credential
// ID. Only Root.Nonce can tell whether it belongs to a key.
func LooksLikeCredentialID(id []byte) bool {
	return len(id) == CredentialIDSize && id[0] == Version
}

// Open checks that id is an spk1 credential ID made by this root for rpID and
// returns its nonce and algorithm.
func (r *Root) Open(rpID string, id []byte) ([]byte, int, error) {
	if !LooksLikeCredentialID(id) {
		return nil, 0, ErrNotOurs
	}

	nonce := id[1 : 1+NonceSize]

	for _, alg := range []int{algES256, algEdDSA} {
		want, err := r.tag(rpID, alg, nonce)
		if err != nil {
			return nil, 0, err
		}

		if subtle.ConstantTimeCompare(want, id[1+NonceSize:]) == 1 {
			return append([]byte(nil), nonce...), alg, nil
		}
	}

	return nil, 0, ErrNotOurs
}

// PrivateKeyBytes returns the raw private key: the P-256 scalar (32 bytes,
// big endian) for ES256, the RFC 8032 seed for EdDSA.
func (r *Root) PrivateKeyBytes(rpID string, nonce []byte, alg int) ([]byte, error) {
	if len(nonce) != NonceSize || rpID == "" {
		return nil, fmt.Errorf("%w: nonce must be %d bytes and the RP ID set", ErrBadInput, NonceSize)
	}

	info := []byte(labelKey)
	info = binary.BigEndian.AppendUint16(info, uint16(int16(alg))) //nolint:gosec // the COSE id as uint16, as specified
	info = append(info, rpHash(rpID)...)
	info = append(info, nonce...)

	switch alg {
	case algES256:
		okm, err := r.expand(info, p256KeyBytes)
		if err != nil {
			return nil, err
		}
		defer clear(okm)

		d := new(big.Int).SetBytes(okm)
		d.Mod(d, p256OrderMinus1)
		d.Add(d, big.NewInt(1))

		return d.FillBytes(make([]byte, 32)), nil
	case algEdDSA:
		return r.expand(info, ed25519.SeedSize)
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupported, alg)
	}
}

// Key returns the private key of a passkey: an *ecdsa.PrivateKey on P-256
// for ES256 (-7), an ed25519.PrivateKey for EdDSA (-8).
func (r *Root) Key(rpID string, nonce []byte, alg int) (crypto.Signer, error) {
	raw, err := r.PrivateKeyBytes(rpID, nonce, alg)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	if alg == algEdDSA {
		return ed25519.NewKeyFromSeed(raw), nil
	}

	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("spk1: %w", err)
	}

	return k, nil
}

// Supported reports whether passkeys can be derived for a COSE algorithm.
func Supported(alg int) bool { return alg == algES256 || alg == algEdDSA }

// PasswordUserKey returns the 64-byte user key of the spectre-v3-s2 password
// scheme. The Spectre v3 site key and templates are used with it unchanged.
func (r *Root) PasswordUserKey() ([]byte, error) {
	return r.expand([]byte(labelPWKey), userKeySize)
}
