package meta_test

import (
	"context"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass/apimock"
	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
)

func TestSiteRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	m := meta.New(apimock.New(), "spectre")

	if _, found, err := m.Site(ctx, "example.com"); err != nil || found {
		t.Fatalf("expected no entry, got found=%v err=%v", found, err)
	}

	in := meta.Site{Counter: 3, Type: spectre.Long, LoginType: spectre.Name, User: "someone-else", Login: "me@example.com"}
	if err := m.SaveSite(ctx, "example.com", in); err != nil {
		t.Fatal(err)
	}

	out, found, err := m.Site(ctx, "example.com")
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}

	in.Algorithm = spectre.Algorithm
	if out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestSiteEntryHoldsNoPassword(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apimock.New()
	m := meta.New(store, "spectre")

	if err := m.SaveSite(ctx, "example.com", meta.DefaultSite()); err != nil {
		t.Fatal(err)
	}

	sec, err := store.Get(ctx, "spectre/sites/example.com", "latest")
	if err != nil {
		t.Fatal(err)
	}

	if sec.Password() != "" {
		t.Fatalf("site entries must never hold a password, got %q", sec.Password())
	}
}

func TestUnknownAlgorithmIsRejected(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	m := meta.New(apimock.New(), "spectre")

	s := meta.DefaultSite()
	if err := m.SaveSite(ctx, "example.com", s); err != nil {
		t.Fatal(err)
	}

	if err := m.SetRaw(ctx, "example.com", "algorithm", "spectre-v99"); err != nil {
		t.Fatal(err)
	}

	if _, _, err := m.Site(ctx, "example.com"); err == nil {
		t.Fatal("expected an error for an unknown algorithm")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	m := meta.New(apimock.New(), "spectre")

	c, err := m.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if c != (meta.Config{}) {
		t.Fatalf("expected empty config, got %+v", c)
	}

	want := meta.Config{User: "dummy-user", SecretEntry: "personal/spectre-master", KeyID: "abc"}
	if err := m.SaveConfig(ctx, want); err != nil {
		t.Fatal(err)
	}

	got, err := m.Config(ctx)
	if err != nil || got != want {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
}

func TestBadSiteNames(t *testing.T) {
	t.Parallel()

	m := meta.New(apimock.New(), "spectre")

	for _, s := range []string{"", "a/b", "..", "../x", " "} {
		if err := m.SaveSite(context.Background(), s, meta.DefaultSite()); err == nil {
			t.Errorf("expected an error for site %q", s)
		}
	}
}

func TestListSites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apimock.New()
	m := meta.New(store, "spectre")

	for _, s := range []string{"b.example", "a.example"} {
		if err := m.SaveSite(ctx, s, meta.DefaultSite()); err != nil {
			t.Fatal(err)
		}
	}

	if err := m.SaveConfig(ctx, meta.Config{User: "u"}); err != nil {
		t.Fatal(err)
	}

	sites, err := m.Sites(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(sites) != 2 || sites[0] != "a.example" || sites[1] != "b.example" {
		t.Fatalf("got %v", sites)
	}
}

func TestSiteUserIsNotReadAsLogin(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apimock.New()
	m := meta.New(store, "spectre")

	s := meta.DefaultSite()
	s.User = "Spectre Name"

	if err := m.SaveSite(ctx, "example.com", s); err != nil {
		t.Fatal(err)
	}

	sec, err := store.Get(ctx, "spectre/sites/example.com", "latest")
	if err != nil {
		t.Fatal(err)
	}

	// gopass-jsonapi takes any of these keys as the site's login name.
	for _, k := range []string{"login", "username", "user", "email"} {
		if v, ok := sec.Get(k); ok {
			t.Fatalf("key %q = %q would be shown as the login name", k, v)
		}
	}
}

func TestSiteOfEntry(t *testing.T) {
	t.Parallel()

	m := meta.New(apimock.New(), "spectre")

	for in, want := range map[string]string{
		"spectre/sites/example.com":  "example.com",
		"/spectre/sites/example.com": "example.com",
		"spectre/sites/a/b":          "",
		"spectre/config":             "",
		"other/sites/example.com":    "",
	} {
		got, ok := m.SiteOfEntry(in)
		if got != want || ok != (want != "") {
			t.Errorf("SiteOfEntry(%q) = %q, %v", in, got, ok)
		}
	}
}
