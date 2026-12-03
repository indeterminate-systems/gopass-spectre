package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
)

// The spk1 test vectors: dummy secrets only.
type spk1Vectors struct {
	Secret string `json:"secret"`
	User   string `json:"user"`
	S2     map[string]struct {
		Hex string `json:"hex"`
	} `json:"s2"`
	Passwords []struct {
		S2Index  int    `json:"s2_index"`
		Site     string `json:"site"`
		Counter  uint32 `json:"counter"`
		Scope    string `json:"scope"`
		Type     string `json:"type"`
		Password string `json:"password"`
	} `json:"passwords"`
}

func loadVectors(t *testing.T) spk1Vectors {
	t.Helper()

	raw, err := os.ReadFile("../../testdata/spk1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var v spk1Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

// s2Harness is a harness with a user, a saved key fingerprint and S2 index 0.
func s2Harness(t *testing.T) (*harness, spk1Vectors) {
	t.Helper()

	v := loadVectors(t)
	h := newHarness(t)
	h.secret = v.Secret

	mustRun(t, h, "config", "--user", v.User)
	mustRun(t, h, "-p", "fingerprint.example") // saves the key-id

	h.app.Stdin = strings.NewReader(v.S2["0"].Hex + "\n")
	mustRun(t, h, "s2", "import")

	return h, v
}

func mustRun(t *testing.T, h *harness, args ...string) {
	t.Helper()

	if err := h.run(t, args...); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
}

func TestS2Import(t *testing.T) {
	t.Parallel()

	h, v := s2Harness(t)

	mustRun(t, h, "config")

	if out := h.out.String(); !strings.Contains(out, "s2-entry: spectre/s2") ||
		!strings.Contains(out, "s2-id: ca1d35cc") || !strings.Contains(out, "passkeys: derived") {
		t.Fatalf("config after import:\n%s", out)
	}

	// The same S2 again is fine, a different one needs --force.
	h.app.Stdin = strings.NewReader(v.S2["0"].Hex)
	mustRun(t, h, "s2", "import")

	h.app.Stdin = strings.NewReader(v.S2["1"].Hex)
	if err := h.run(t, "s2", "import"); err == nil {
		t.Fatal("a different S2 replaced the old one without --force")
	}

	h.app.Stdin = strings.NewReader("abcd")
	if err := h.run(t, "s2", "import", "--force"); err == nil {
		t.Fatal("short S2 accepted")
	}

	mustRun(t, h, "config", "--passkeys", "stored")
	if !strings.Contains(h.out.String(), "passkeys: stored") {
		t.Fatal(h.out.String())
	}
}

func TestS2PasswordVectors(t *testing.T) {
	t.Parallel()

	h, v := s2Harness(t)

	for _, pw := range v.Passwords {
		if pw.S2Index != 0 {
			continue
		}

		c := strconv.FormatUint(uint64(pw.Counter), 10)
		mustRun(t, h, "set", pw.Site, "--algorithm", "s2", "--type", pw.Type, "--counter", c)

		args := []string{"-p", "-c", c, "-t", pw.Type, pw.Site}
		if pw.Scope == "Identification" {
			args = append([]string{"--login"}, args...)
		}

		mustRun(t, h, args...)

		if got := strings.TrimSpace(h.out.String()); got != pw.Password {
			t.Errorf("%s %d %s %s: %q, want %q", pw.Site, pw.Counter, pw.Scope, pw.Type, got, pw.Password)
		}
	}

	// Without S2, an s2 site can't be derived.
	h2 := newHarness(t)
	h2.secret = v.Secret
	mustRun(t, h2, "config", "--user", v.User)

	if err := h2.run(t, "set", "example.com", "--algorithm", "s2"); err == nil {
		t.Fatal("spectre-v3-s2 accepted without S2")
	}
}

func TestS2HostLogin(t *testing.T) {
	t.Parallel()

	h, v := s2Harness(t)
	mustRun(t, h, "set", "example.com", "--algorithm", "spectre-v3-s2", "--type", "maximum")

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/example.com"}, "")
	if resp["password"] != v.Passwords[0].Password {
		t.Fatalf("got %v, want %q", resp, v.Passwords[0].Password)
	}
}

// --- passkeys ---------------------------------------------------------------

const origin = "https://example.com"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, v any) []byte {
	t.Helper()

	s, _ := v.(string)

	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("bad base64url %q: %v", s, err)
	}

	return b
}

func createMsg(alg int, extra map[string]any) map[string]any {
	opts := map[string]any{
		"rp":               map[string]any{"name": "Example"},
		"user":             map[string]any{"id": b64([]byte("user-handle-1")), "name": "me@example.com", "displayName": "Me"},
		"challenge":        b64([]byte("create-challenge")),
		"pubKeyCredParams": []any{map[string]any{"type": "public-key", "alg": alg}},
		"extensions":       map[string]any{"credProps": true},
	}

	for k, v := range extra {
		opts[k] = v
	}

	return map[string]any{"type": "passkeyCreate", "origin": origin, "options": opts}
}

func getOpts(allow ...[]byte) map[string]any {
	opts := map[string]any{"challenge": b64([]byte("get-challenge")), "userVerification": "preferred"}

	if len(allow) > 0 {
		var list []any
		for _, id := range allow {
			list = append(list, map[string]any{"type": "public-key", "id": b64(id)})
		}

		opts["allowCredentials"] = list
	}

	return opts
}

func field(t *testing.T, m map[string]any, path ...string) any {
	t.Helper()

	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %v", path, m)
		}

		cur = mm[p]
	}

	return cur
}

// verify checks an assertion signature with the public key of a
// registration.
func verify(t *testing.T, spki []byte, get map[string]any) {
	t.Helper()

	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}

	authData := unb64(t, field(t, get, "credential", "response", "authenticatorData"))
	cdj := unb64(t, field(t, get, "credential", "response", "clientDataJSON"))
	sig := unb64(t, field(t, get, "credential", "response", "signature"))
	cdh := sha256.Sum256(cdj)
	signed := append(append([]byte(nil), authData...), cdh[:]...)

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			t.Fatal("ES256 assertion does not verify")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, signed, sig) {
			t.Fatal("EdDSA assertion does not verify")
		}
	default:
		t.Fatalf("unexpected key %T", pub)
	}

	if !strings.Contains(string(cdj), `"origin":"https://example.com"`) || !strings.Contains(string(cdj), `"type":"webauthn.get"`) {
		t.Fatalf("client data %s", cdj)
	}
}

func TestDerivedPasskeyCeremonies(t *testing.T) {
	t.Parallel()

	for _, alg := range []int{-7, -8} {
		h, _ := s2Harness(t)
		asks := h.asks

		created := h.serve(t, createMsg(alg, nil), "")
		if created == nil || created["credential"] == nil {
			t.Fatalf("alg %d: create not answered here: %v", alg, created)
		}

		if h.asks != asks+1 {
			t.Fatalf("expected one dialog for the master secret, got %d", h.asks-asks)
		}

		id := unb64(t, field(t, created, "credential", "rawId"))
		if len(id) != 33 || id[0] != 1 {
			t.Fatalf("credential id %x", id)
		}

		authData := unb64(t, field(t, created, "credential", "response", "authenticatorData"))
		if flags := authData[32]; flags&0x1d != 0x1d { // UP, UV, BE, BS
			t.Fatalf("flags %08b", flags)
		}

		if field(t, created, "credential", "clientExtensionResults", "credProps", "rk") != true {
			t.Fatal("credProps missing")
		}

		spki := unb64(t, field(t, created, "credential", "response", "publicKey"))
		entry, _ := created["entry"].(string)

		if !strings.HasPrefix(entry, "spectre/passkeys/example.com/") {
			t.Fatalf("record %q", entry)
		}

		// The record holds no key.
		sec, err := h.store.Get(context.Background(), entry, "latest")
		if err != nil || strings.Contains(string(sec.Bytes()), "passkey:") || sec.Password() != "" {
			t.Fatalf("record %q: %v", sec.Bytes(), err)
		}

		// Query merges the derived passkey into gopass-jsonapi's answer.
		h.jsonapi = frame(t, map[string]any{"credentials": []any{map[string]any{"id": b64(make([]byte, 32)), "entry": "passkeys/example.com/stored", "user_name": "other"}}})
		q := h.serve(t, map[string]any{"type": "passkeyQuery", "origin": origin, "options": getOpts()}, "")

		creds, _ := q["credentials"].([]any)
		if len(creds) != 2 || !strings.HasSuffix(creds[1].(map[string]any)["user_display_name"].(string), "(derived)") {
			t.Fatalf("query %v", q)
		}

		// With nothing stored, the derived one is offered alone.
		h.jsonapi = frame(t, map[string]any{"error": "no matching passkey found", "error_name": "NotAllowedError", "fallback": true})
		q = h.serve(t, map[string]any{"type": "passkeyQuery", "origin": origin, "options": getOpts()}, "")

		if creds, _ := q["credentials"].([]any); len(creds) != 1 {
			t.Fatalf("query %v", q)
		}

		get := h.serve(t, map[string]any{"type": "passkeyGet", "origin": origin, "options": getOpts(), "credential_id": b64(id)}, "")
		if get["credential"] == nil {
			t.Fatalf("get %v", get)
		}

		verify(t, spki, get)

		if string(unb64(t, field(t, get, "credential", "response", "userHandle"))) != "user-handle-1" {
			t.Fatal("user handle")
		}

		// Losing the record loses nothing: the site names the credential and
		// the key is derived again.
		mustRun(t, h, "passkey", "rm", entry)

		get = h.serve(t, map[string]any{"type": "passkeyGet", "origin": origin, "options": getOpts(id), "credential_id": b64(id)}, "")
		if get["credential"] == nil || get["warning"] == nil {
			t.Fatalf("get without record %v", get)
		}

		verify(t, spki, get)

		if field(t, get, "credential", "response", "userHandle") != nil {
			t.Fatal("a user handle was made up")
		}

		// Another RP can't use it.
		get = h.serve(t, map[string]any{"type": "passkeyGet", "origin": "https://other.example", "options": getOpts(id), "credential_id": b64(id)}, "")
		if get["credential"] != nil || get["error_name"] != "NotAllowedError" {
			t.Fatalf("other RP %v", get)
		}

		// The excluded credential is reported as registered.
		ex := h.serve(t, createMsg(alg, map[string]any{"excludeCredentials": []any{map[string]any{"type": "public-key", "id": b64(id)}}}), "")
		if ex["error_name"] != "InvalidStateError" {
			t.Fatalf("exclude %v", ex)
		}
	}
}

func TestDerivedPasskeyWrongS2(t *testing.T) {
	t.Parallel()

	h, v := s2Harness(t)
	created := h.serve(t, createMsg(-7, nil), "")
	id := unb64(t, field(t, created, "credential", "rawId"))

	// Another S2 derives other keys: the credential ID is not accepted.
	h.app.Stdin = strings.NewReader(v.S2["1"].Hex)
	mustRun(t, h, "s2", "import", "--force")

	get := h.serve(t, map[string]any{"type": "passkeyGet", "origin": origin, "options": getOpts(), "credential_id": b64(id)}, "")
	if get["credential"] != nil || get["error_name"] != "NotAllowedError" {
		t.Fatalf("get with another S2: %v", get)
	}

	// A tampered S2 entry is caught by the s2-id.
	sec := secrets.NewAKV()
	sec.SetPassword(v.S2["0"].Hex)
	_ = h.store.Set(context.Background(), "spectre/s2", sec)

	get = h.serve(t, map[string]any{"type": "passkeyGet", "origin": origin, "options": getOpts(), "credential_id": b64(id)}, "")
	if e, _ := get["error"].(string); !strings.Contains(e, "s2-id") {
		t.Fatalf("tampered S2 entry: %v", get)
	}

	// A mistyped master secret creates nothing.
	h.secret = "not the master secret"

	created = h.serve(t, createMsg(-7, nil), "")
	if e, _ := created["error"].(string); !strings.Contains(e, "key-id") {
		t.Fatalf("create with a wrong master secret: %v", created)
	}
}

func TestDerivedPasskeySecretEntry(t *testing.T) {
	t.Parallel()

	h, v := s2Harness(t)

	sec := secrets.NewAKV()
	sec.SetPassword(v.Secret)
	_ = h.store.Set(context.Background(), "personal/master", sec)
	mustRun(t, h, "config", "--secret-entry", "personal/master")

	asks := h.asks

	created := h.serve(t, createMsg(-7, nil), "")
	authData := unb64(t, field(t, created, "credential", "response", "authenticatorData"))

	if h.confirms != 1 || h.asks != asks || authData[32]&0x04 != 0 {
		t.Fatalf("confirms %d, asks %d, flags %08b: a confirmation is not a verification", h.confirms, h.asks-asks, authData[32])
	}

	// A site that requires verification gets the master secret dialog.
	uv := createMsg(-7, map[string]any{"authenticatorSelection": map[string]any{"userVerification": "required"}})
	uv["options"].(map[string]any)["user"] = map[string]any{"id": b64([]byte("user-2")), "name": "two", "displayName": "Two"}

	created = h.serve(t, uv, "")
	authData = unb64(t, field(t, created, "credential", "response", "authenticatorData"))

	if h.asks != asks+1 || authData[32]&0x04 == 0 {
		t.Fatalf("asks %d, flags %08b", h.asks-asks, authData[32])
	}

	// No means no.
	h.refuse = true

	if r := h.serve(t, createMsg(-7, nil), ""); r["error_name"] != "NotAllowedError" || r["credential"] != nil {
		t.Fatalf("declined: %v", r)
	}
}

func TestPasskeysForwardedWithoutS2(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	mustRun(t, h, "config", "--user", dummyUser)

	for _, msg := range []map[string]any{
		createMsg(-7, nil),
		{"type": "passkeyQuery", "origin": origin, "options": getOpts()},
		{"type": "passkeyGet", "origin": origin, "options": getOpts(), "credential_id": b64(make([]byte, 32))},
	} {
		if resp := h.serve(t, msg, ""); resp != nil {
			t.Fatalf("%v answered here: %v", msg["type"], resp)
		}
	}

	// "passkeys: stored" keeps creating stored passkeys.
	hs, _ := s2Harness(t)
	mustRun(t, hs, "config", "--passkeys", "stored")

	if resp := hs.serve(t, createMsg(-7, nil), ""); resp != nil {
		t.Fatalf("create answered here: %v", resp)
	}
}
