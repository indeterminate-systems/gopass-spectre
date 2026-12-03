package app_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass/apimock"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/indeterminate-systems/gopass-spectre/internal/app"
	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
)

// Dummy inputs only.
const (
	dummyUser   = "dummy-user"
	dummySecret = "dummy master secret 0"
)

type closer struct{ *apimock.MockAPI }

func (closer) Close(context.Context) error { return nil }

type harness struct {
	store   *apimock.MockAPI
	app     *app.App
	out     *bytes.Buffer
	errOut  *bytes.Buffer
	copied  []string
	prompts int
	asks    int
	secret  string
	fwd     [][]byte
	// confirms counts Confirm dialogs; refuse makes them answer no.
	confirms int
	refuse   bool
	// jsonapi is what the stand-in for gopass-jsonapi answers (default: the
	// marker FORWARDED).
	jsonapi []byte
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	h := &harness{store: apimock.New(), out: &bytes.Buffer{}, errOut: &bytes.Buffer{}, secret: dummySecret}
	h.app = &app.App{
		OpenStore: func(context.Context) (app.Store, error) { return closer{h.store}, nil },
		Prompt: func(context.Context, string) (string, error) {
			h.prompts++

			return h.secret, nil
		},
		Copy: func(_ context.Context, _ string, content []byte, _ int) error {
			h.copied = append(h.copied, string(content))

			return nil
		},
		Unclip: func(context.Context, string, string, bool) error { return nil },
		AskSecret: func(context.Context, string) (string, error) {
			h.asks++

			return h.secret, nil
		},
		Confirm: func(context.Context, string) (bool, error) {
			h.confirms++

			return !h.refuse, nil
		},
		Forward: func(_ context.Context, frame []byte, rest io.Reader, out io.Writer) error {
			restBytes, _ := io.ReadAll(rest)
			h.fwd = append(h.fwd, append(append([]byte(nil), frame...), restBytes...))

			answer := h.jsonapi
			if answer == nil {
				answer = []byte("FORWARDED")
			}

			_, err := out.Write(answer)

			return err
		},
		Stdin:  strings.NewReader(""),
		Stdout: h.out,
		Stderr: h.errOut,
	}

	return h
}

func (h *harness) run(t *testing.T, args ...string) error {
	t.Helper()
	h.out.Reset()
	h.errOut.Reset()

	return h.app.Command().Run(context.Background(), append([]string{"gopass-spectre"}, args...))
}

func TestDeriveCopiesByDefault(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	if err := h.run(t, "--user", dummyUser, "example.com"); err != nil {
		t.Fatal(err)
	}

	// Kaster vector: dummy-user / maximum / authentication / counter 1.
	if len(h.copied) != 1 || h.copied[0] != "k9#27P)FrkkimU5zfDNt" {
		t.Fatalf("copied %v", h.copied)
	}

	if h.out.Len() != 0 {
		t.Fatalf("nothing may be printed without --print, got %q", h.out.String())
	}
}

func TestDerivePrint(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	if err := h.run(t, "--user", dummyUser, "--print", "example.com"); err != nil {
		t.Fatal(err)
	}

	if got := strings.TrimSpace(h.out.String()); got != "k9#27P)FrkkimU5zfDNt" {
		t.Fatalf("printed %q", got)
	}

	if len(h.copied) != 0 {
		t.Fatal("--print must not touch the clipboard")
	}
}

func TestSiteSettingsAreUsed(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	if err := h.run(t, "set", "example.com", "--type", "long", "--counter", "3"); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "--user", dummyUser, "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	// Cross-check: the same settings given as flags must give the same result.
	want := strings.TrimSpace(h.out.String())

	h2 := newHarness(t)
	if err := h2.run(t, "--user", dummyUser, "-p", "-t", "long", "-c", "3", "example.com"); err != nil {
		t.Fatal(err)
	}

	if got := strings.TrimSpace(h2.out.String()); got != want || got == "" {
		t.Fatalf("stored settings gave %q, flags gave %q", want, got)
	}
}

func TestBumpRotatesPassword(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	_ = h.run(t, "--user", dummyUser, "-p", "example.com")
	before := h.out.String()

	if err := h.run(t, "set", "example.com", "--bump"); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(h.out.String(), "counter 2") {
		t.Fatalf("got %q", h.out.String())
	}

	_ = h.run(t, "--user", dummyUser, "-p", "example.com")
	if h.out.String() == before {
		t.Fatal("bumping the counter must change the password")
	}
}

func TestNoUser(t *testing.T) {
	h := newHarness(t)
	t.Setenv("GOPASS_SPECTRE_USER", "")

	if err := h.run(t, "example.com"); !errors.Is(err, app.ErrNoUser) {
		t.Fatalf("got %v", err)
	}
}

func TestConfigUserAndKeyID(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	if err := h.run(t, "config", "--user", dummyUser); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(h.errOut.String(), "fingerprint") {
		t.Fatalf("expected a note about the saved fingerprint, got %q", h.errOut.String())
	}

	h.secret = "dummy master secret TYPO"
	if err := h.run(t, "-p", "example.com"); !errors.Is(err, app.ErrKeyMismatch) {
		t.Fatalf("a mistyped master secret must be caught, got %v", err)
	}

	if h.out.Len() != 0 {
		t.Fatal("nothing may be printed on a key mismatch")
	}
}

func TestSecretEntryIsOptIn(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	ctx := context.Background()

	sec := secrets.NewAKV()
	sec.SetPassword(dummySecret)

	if err := h.store.Set(ctx, "personal/spectre-master", sec); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "--user", dummyUser, "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	if h.prompts != 1 {
		t.Fatal("without a secret entry the master secret must be prompted for")
	}

	if err := h.run(t, "config", "--user", dummyUser, "--secret-entry", "personal/spectre-master"); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	if h.prompts != 1 {
		t.Fatal("with a secret entry there must be no prompt")
	}

	if got := strings.TrimSpace(h.out.String()); got != "k9#27P)FrkkimU5zfDNt" {
		t.Fatalf("got %q", got)
	}

	if err := h.run(t, "--ask", "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	if h.prompts != 2 {
		t.Fatal("--ask must prompt even with a secret entry")
	}
}

func TestSecretStdin(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.app.Stdin = strings.NewReader(dummySecret + "\n")

	if err := h.run(t, "--user", dummyUser, "--secret-stdin", "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	if h.prompts != 0 {
		t.Fatal("--secret-stdin must not prompt")
	}

	if got := strings.TrimSpace(h.out.String()); got != "k9#27P)FrkkimU5zfDNt" {
		t.Fatalf("got %q", got)
	}
}

func TestLoginAndAnswer(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	// Kaster vector: dummy-user / name / identification.
	if err := h.run(t, "--user", dummyUser, "-p", "--login", "example.com"); err != nil {
		t.Fatal(err)
	}

	login := strings.TrimSpace(h.out.String())
	if login == "" || strings.ContainsAny(login, "0123456789") {
		t.Fatalf("unexpected login %q", login)
	}

	if err := h.run(t, "--user", dummyUser, "-p", "--answer", "mother", "example.com"); err != nil {
		t.Fatal(err)
	}

	a1 := strings.TrimSpace(h.out.String())

	if err := h.run(t, "--user", dummyUser, "-p", "--answer", "pet", "example.com"); err != nil {
		t.Fatal(err)
	}

	if a2 := strings.TrimSpace(h.out.String()); a1 == a2 || strings.Count(a1, " ") < 2 {
		t.Fatalf("answers must differ per keyword and be phrases: %q %q", a1, a2)
	}
}

func TestNothingDerivedIsStored(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	ctx := context.Background()

	if err := h.run(t, "config", "--user", dummyUser); err != nil {
		t.Fatal(err)
	}

	if err := h.run(t, "--save", "-t", "long", "-p", "example.com"); err != nil {
		t.Fatal(err)
	}

	pw := strings.TrimSpace(h.out.String())

	names, _ := h.store.List(ctx)
	for _, n := range names {
		sec, err := h.store.Get(ctx, n, "latest")
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Contains(sec.Bytes(), []byte(pw)) {
			t.Fatalf("entry %s contains the derived password", n)
		}

		if bytes.Contains(sec.Bytes(), []byte(dummySecret)) {
			t.Fatalf("entry %s contains the master secret", n)
		}
	}

	st, found, err := meta.New(h.store, "spectre").Site(ctx, "example.com")
	if err != nil || !found || st.Type.String() != "long" {
		t.Fatalf("--save must store the type: %+v %v %v", st, found, err)
	}
}

func TestStatelessNeverOpensStore(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.app.OpenStore = func(context.Context) (app.Store, error) {
		t.Fatal("--stateless must not open gopass")

		return nil, nil
	}

	if err := h.run(t, "--stateless", "--user", dummyUser, "-p", "example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestIDNSiteIsPunycoded(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	_ = h.run(t, "--user", dummyUser, "-p", "-t", "long", "bücher.example")
	a := h.out.String()

	_ = h.run(t, "--user", dummyUser, "-p", "-t", "long", "xn--bcher-kva.example")
	if a == "" || a != h.out.String() {
		t.Fatalf("IDN and punycode forms must agree: %q %q", a, h.out.String())
	}
}

func TestRuleWarning(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	// 163.com allows at most 16 characters, so a maximum (20 char) password breaks it.
	if err := h.run(t, "--user", dummyUser, "-p", "163.com"); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(h.errOut.String(), "longer than 16") || !strings.Contains(h.errOut.String(), "--type") {
		t.Fatalf("expected a rule warning with a suggestion, got %q", h.errOut.String())
	}
}
