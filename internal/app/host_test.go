package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/indeterminate-systems/gopass-spectre/internal/nativemsg"
)

func frame(t *testing.T, v any) []byte {
	t.Helper()

	var b bytes.Buffer
	if err := nativemsg.Write(&b, v); err != nil {
		t.Fatal(err)
	}

	return b.Bytes()
}

// serve runs "jsonapi listen" with one message (plus extra trailing input) and
// returns the decoded response, or nil if the request was forwarded.
func (h *harness) serve(t *testing.T, msg any, extra string) map[string]any {
	t.Helper()

	h.app.Stdin = withTrailing(frame(t, msg), extra)
	h.out.Reset()

	if err := h.app.Command().Run(context.Background(), []string{"gopass-spectre", "jsonapi", "listen"}); err != nil {
		t.Fatal(err)
	}

	if h.out.String() == "FORWARDED" {
		return nil
	}

	body, _, err := nativemsg.Read(bytes.NewReader(h.out.Bytes()))
	if err != nil {
		t.Fatalf("bad response %q: %v", h.out.String(), err)
	}

	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}

	return resp
}

func withTrailing(b []byte, extra string) *bytes.Reader {
	return bytes.NewReader(append(append([]byte(nil), b...), extra...))
}

func cliPassword(t *testing.T, h *harness, args ...string) string {
	t.Helper()

	if err := h.run(t, append([]string{"--user", dummyUser, "-p"}, args...)...); err != nil {
		t.Fatal(err)
	}

	return strings.TrimSpace(h.out.String())
}

func TestHostDerivesLogin(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	if err := h.run(t, "config", "--user", dummyUser); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "set", "example.com", "--type", "long", "--username", "me@example.com"); err != nil {
		t.Fatal(err)
	}

	want := cliPassword(t, h, "example.com")

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/example.com"}, "")
	if resp == nil {
		t.Fatal("a spectre site login must not be forwarded")
	}

	if resp["password"] != want || resp["username"] != "me@example.com" {
		t.Fatalf("got %v, want password %q", resp, want)
	}

	if h.asks != 1 {
		t.Fatalf("expected one pinentry prompt, got %d", h.asks)
	}
}

func TestHostDerivedUsername(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	_ = h.run(t, "config", "--user", dummyUser)
	_ = h.run(t, "set", "example.com", "--username", "derived")

	wantLogin := cliPassword(t, h, "--login", "example.com")

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/example.com"}, "")
	if resp["username"] != wantLogin || resp["username"] == "" {
		t.Fatalf("got %v, want username %q", resp, wantLogin)
	}
}

func TestHostForwardsEverythingElse(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	for _, msg := range []map[string]string{
		{"type": "getLogin", "entry": "websites/example.com/me"},
		{"type": "copyToClipboard", "entry": "spectre/sites/example.com", "key": "login"},
		{"type": "query", "query": "example"},
		{"type": "queryHost", "host": "example.com"},
		{"type": "passkeyGet"},
		{"type": "passkeyCreate"},
		{"type": "getVersion"},
	} {
		h.fwd = nil

		if resp := h.serve(t, msg, "TRAILING"); resp != nil {
			t.Fatalf("%v: expected forwarding, got %v", msg, resp)
		}

		want := append(frame(t, msg), "TRAILING"...)
		if len(h.fwd) != 1 || !bytes.Equal(h.fwd[0], want) {
			t.Fatalf("%v: forwarded %q, want %q (message plus the rest of the input)", msg, h.fwd, want)
		}
	}

	if h.asks != 0 {
		t.Fatal("forwarded requests must not ask for the master secret")
	}
}

func TestHostCopyToClipboard(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	_ = h.run(t, "config", "--user", dummyUser)
	_ = h.run(t, "set", "example.com")
	want := cliPassword(t, h, "example.com")

	resp := h.serve(t, map[string]string{"type": "copyToClipboard", "entry": "spectre/sites/example.com"}, "")
	if resp["status"] != "ok" || len(h.copied) != 1 || h.copied[0] != want {
		t.Fatalf("resp %v copied %v", resp, h.copied)
	}
}

func TestHostKeyMismatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	_ = h.run(t, "config", "--user", dummyUser)
	_ = h.run(t, "set", "example.com")
	_ = cliPassword(t, h, "example.com") // stores the key id

	h.secret = "dummy master secret TYPO"

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/example.com"}, "")
	if _, ok := resp["password"]; ok || resp["error"] == nil {
		t.Fatalf("a mistyped master secret must give an error and no password: %v", resp)
	}
}

func TestHostSecretEntry(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	sec := secrets.NewAKV()
	sec.SetPassword(dummySecret)
	_ = h.store.Set(context.Background(), "personal/spectre-master", sec)
	_ = h.run(t, "config", "--user", dummyUser, "--secret-entry", "personal/spectre-master")
	_ = h.run(t, "set", "example.com")

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/example.com"}, "")
	if resp["password"] != "k9#27P)FrkkimU5zfDNt" || h.asks != 0 {
		t.Fatalf("resp %v, asks %d", resp, h.asks)
	}
}

func TestHostUnknownSite(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	_ = h.run(t, "config", "--user", dummyUser)

	resp := h.serve(t, map[string]string{"type": "getLogin", "entry": "spectre/sites/nope.example"}, "")
	if resp["error"] == nil {
		t.Fatalf("expected an error, got %v", resp)
	}
}

func TestHostBadMessage(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.app.Stdin = bytes.NewReader([]byte{3, 0, 0, 0, '{', 'x', '}'})
	h.out.Reset()

	if err := h.app.Command().Run(context.Background(), []string{"gopass-spectre", "jsonapi", "listen"}); err != nil {
		t.Fatal(err)
	}

	body, _, err := nativemsg.Read(bytes.NewReader(h.out.Bytes()))
	if err != nil || !strings.Contains(string(body), "error") {
		t.Fatalf("got %q %v", h.out.String(), err)
	}
}

func TestHostGetData(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	_ = h.run(t, "set", "example.com", "--username", "me@example.com")

	resp := h.serve(t, map[string]string{"type": "getData", "entry": "spectre/sites/example.com"}, "")
	if resp["login"] != "me@example.com" || resp["type"] != "maximum" {
		t.Fatalf("got %v", resp)
	}

	if _, ok := resp["current_totp"]; ok {
		t.Fatal("no TOTP may be computed for a site entry")
	}

	if h.asks != 0 {
		t.Fatal("getData must not ask for the master secret")
	}
}
