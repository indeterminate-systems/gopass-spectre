package spk1_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
)

type vectors struct {
	Secret string `json:"secret"`
	User   string `json:"user"`
	KeyID  string `json:"key_id"`
	S2     map[string]struct {
		Hex  string `json:"hex"`
		S2ID string `json:"s2_id"`
	} `json:"s2"`
	Passkeys []struct {
		S2Index      int    `json:"s2_index"`
		RPID         string `json:"rp_id"`
		Nonce        string `json:"nonce"`
		Alg          int    `json:"alg"`
		CredentialID string `json:"credential_id"`
		Private      string `json:"private"`
		Public       string `json:"public"`
	} `json:"passkeys"`
	Passwords []struct {
		S2Index    int    `json:"s2_index"`
		Site       string `json:"site"`
		Counter    uint32 `json:"counter"`
		Scope      string `json:"scope"`
		Type       string `json:"type"`
		Password   string `json:"password"`
		V3Password string `json:"v3_password"`
	} `json:"passwords"`
}

func load(t *testing.T) (vectors, []byte, map[int]*spk1.Root) {
	t.Helper()

	raw, err := os.ReadFile("../testdata/spk1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	uk, err := spectre.UserKey(v.User, v.Secret)
	if err != nil {
		t.Fatal(err)
	}

	if got := spectre.KeyID(uk); got != v.KeyID {
		t.Fatalf("key id %s, want %s", got, v.KeyID)
	}

	roots := map[int]*spk1.Root{}

	for idx, s := range v.S2 {
		s2, err := spk1.ParseS2(s.Hex)
		if err != nil {
			t.Fatal(err)
		}

		if got := spk1.S2ID(s2); got != s.S2ID {
			t.Errorf("s2-id %s, want %s", got, s.S2ID)
		}

		r, err := spk1.NewRoot(uk, s2)
		if err != nil {
			t.Fatal(err)
		}

		i := int(idx[0] - '0')
		roots[i] = r
	}

	return v, uk, roots
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestPasskeyVectors(t *testing.T) {
	v, _, roots := load(t)
	if len(v.Passkeys) == 0 {
		t.Fatal("no vectors")
	}

	for _, pk := range v.Passkeys {
		r := roots[pk.S2Index]
		nonce := unhex(t, pk.Nonce)

		id, err := r.CredentialID(pk.RPID, nonce, pk.Alg)
		if err != nil {
			t.Fatal(err)
		}

		if hex.EncodeToString(id) != pk.CredentialID {
			t.Errorf("%s/%d: credential id %x, want %s", pk.RPID, pk.Alg, id, pk.CredentialID)
		}

		got, alg, err := r.Open(pk.RPID, id)
		if err != nil || !bytes.Equal(got, nonce) || alg != pk.Alg {
			t.Errorf("%s: own credential id not accepted: %d %v", pk.RPID, alg, err)
		}

		priv, err := r.PrivateKeyBytes(pk.RPID, nonce, pk.Alg)
		if err != nil {
			t.Fatal(err)
		}

		if hex.EncodeToString(priv) != pk.Private {
			t.Errorf("%s/%d: private %x, want %s", pk.RPID, pk.Alg, priv, pk.Private)
		}

		key, err := r.Key(pk.RPID, nonce, pk.Alg)
		if err != nil {
			t.Fatal(err)
		}

		var pub []byte

		switch k := key.(type) {
		case *ecdsa.PrivateKey:
			pub, err = k.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
		case ed25519.PrivateKey:
			pub = k.Public().(ed25519.PublicKey)
		}

		if hex.EncodeToString(pub) != pk.Public {
			t.Errorf("%s/%d: public %x, want %s", pk.RPID, pk.Alg, pub, pk.Public)
		}

		msg := sha256.Sum256([]byte("spk1"))
		opts := crypto.SignerOpts(crypto.SHA256)
		signed := msg[:]

		if pk.Alg == -8 {
			opts, signed = crypto.Hash(0), []byte("spk1")
		}

		sig, err := key.Sign(rand.Reader, signed, opts)
		if err != nil {
			t.Fatal(err)
		}

		switch k := key.(type) {
		case *ecdsa.PrivateKey:
			if !ecdsa.VerifyASN1(&k.PublicKey, signed, sig) {
				t.Error("ecdsa signature does not verify")
			}
		case ed25519.PrivateKey:
			if !ed25519.Verify(k.Public().(ed25519.PublicKey), signed, sig) {
				t.Error("ed25519 signature does not verify")
			}
		}
	}
}

func TestCredentialIDBinding(t *testing.T) {
	v, _, roots := load(t)
	pk := v.Passkeys[0]
	id := unhex(t, pk.CredentialID)

	if _, _, err := roots[pk.S2Index].Open("other.example", id); !errors.Is(err, spk1.ErrNotOurs) {
		t.Errorf("credential id accepted at another RP: %v", err)
	}

	other := roots[1-pk.S2Index]
	if _, _, err := other.Open(pk.RPID, id); !errors.Is(err, spk1.ErrNotOurs) {
		t.Errorf("credential id accepted with another S2: %v", err)
	}

	bad := bytes.Clone(id)
	bad[len(bad)-1] ^= 1

	if _, _, err := roots[pk.S2Index].Open(pk.RPID, bad); !errors.Is(err, spk1.ErrNotOurs) {
		t.Errorf("tampered credential id accepted: %v", err)
	}

	if _, _, err := roots[pk.S2Index].Open(pk.RPID, id[:20]); !errors.Is(err, spk1.ErrNotOurs) {
		t.Errorf("short credential id accepted: %v", err)
	}

	fresh, err := roots[0].NewCredentialID("example.com", -8, rand.Reader)
	if err != nil || !spk1.LooksLikeCredentialID(fresh) {
		t.Fatalf("new credential id %x: %v", fresh, err)
	}
}

func TestPasswordVectors(t *testing.T) {
	v, uk, roots := load(t)

	for _, pw := range v.Passwords {
		typ, err := spectre.ParseType(pw.Type)
		if err != nil {
			t.Fatal(err)
		}

		purpose, err := spectre.ParsePurpose(pw.Scope)
		if err != nil {
			t.Fatal(err)
		}

		v3, err := spectre.Password(uk, pw.Site, pw.Counter, purpose, "", typ)
		if err != nil || v3 != pw.V3Password {
			t.Errorf("%s: v3 %q, want %q (%v)", pw.Site, v3, pw.V3Password, err)
		}

		uk2, err := roots[pw.S2Index].PasswordUserKey()
		if err != nil {
			t.Fatal(err)
		}

		got, err := spectre.Password(uk2, pw.Site, pw.Counter, purpose, "", typ)
		if err != nil || got != pw.Password {
			t.Errorf("%s/%d: %q, want %q (%v)", pw.Site, pw.S2Index, got, pw.Password, err)
		}
	}
}

func TestBadInput(t *testing.T) {
	if _, err := spk1.NewRoot(make([]byte, 64), make([]byte, 31)); !errors.Is(err, spk1.ErrBadInput) {
		t.Error("short S2 accepted")
	}

	if _, err := spk1.ParseS2("abcd"); !errors.Is(err, spk1.ErrBadInput) {
		t.Error("short hex accepted")
	}

	r, _ := spk1.NewRoot(make([]byte, 64), make([]byte, 32))
	if _, err := r.Key("example.com", make([]byte, 16), -257); !errors.Is(err, spk1.ErrUnsupported) {
		t.Error("RSA accepted")
	}

	r.Wipe()

	if _, err := r.CredentialID("example.com", make([]byte, 16), -7); err == nil {
		t.Error("wiped root still works")
	}
}
