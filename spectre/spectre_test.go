package spectre_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/indeterminate-systems/gopass-spectre/spectre"
)

type vector struct {
	User     string `json:"user"`
	Secret   string `json:"secret"`
	Site     string `json:"site"`
	Counter  int64  `json:"counter"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Note     string `json:"note"`
	Password string `json:"password"`
}

// knownKasterDifferences lists the vectors where gopass-spectre deliberately
// follows Spectre v3 instead of Kaster (see docs/step1-decisions.md §5). The
// value is the expected gopass-spectre output. The non-IDN values were
// cross-checked against go.jolheiser.com/go-spectre, an independent Spectre v3
// implementation. The IDN value is Kaster's own output for the punycode form.
var knownKasterDifferences = map[string]string{
	"non-ascii username: char length != byte length": "CofaWevo9-Guqx",
	"IDN site: char length != byte length":            "", // filled from the punycode vector
	"long username: length byte >= 0x80":              "RiyaGodo8^Daco",
}

func loadVectors(t *testing.T) []vector {
	t.Helper()

	b, err := os.ReadFile("../testdata/kaster-vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var vs []vector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}

	if len(vs) != 43 {
		t.Fatalf("expected 43 vectors, got %d", len(vs))
	}

	return vs
}

func TestKasterVectors(t *testing.T) {
	t.Parallel()

	vs := loadVectors(t)

	for _, v := range vs {
		if v.Note == "punycode site" {
			knownKasterDifferences["IDN site: char length != byte length"] = v.Password
		}
	}

	keys := map[[2]string][]byte{}

	for _, v := range vs {
		want := v.Password
		if alt, ok := knownKasterDifferences[v.Note]; ok {
			if alt == v.Password {
				t.Fatalf("%s: known difference equals Kaster output, update the table", v.Note)
			}

			want = alt
		}

		k := [2]string{v.User, v.Secret}
		if keys[k] == nil {
			uk, err := spectre.UserKey(v.User, v.Secret)
			if err != nil {
				t.Fatal(err)
			}

			keys[k] = uk
		}

		typ, err := spectre.ParseType(v.Type)
		if err != nil {
			t.Fatal(err)
		}

		purpose, err := spectre.ParsePurpose(v.Scope)
		if err != nil {
			t.Fatal(err)
		}

		// Kaster passes the counter as a signed 32 bit int, Spectre as
		// unsigned. Both write the same 4 big-endian bytes.
		counter := uint32(int32(v.Counter))

		got, err := spectre.Password(keys[k], v.Site, counter, purpose, "", typ)
		if err != nil {
			t.Fatalf("%s: %v", v.Note, err)
		}

		if got != want {
			t.Errorf("%s (%s/%s/%d): got %q, want %q", v.Note, v.Type, v.Scope, v.Counter, got, want)
		}
	}
}

func TestKasterUpstreamVectors(t *testing.T) {
	t.Parallel()

	// From Kaster's own PasswordGenerationTest.
	uk, err := spectre.UserKey("Bender", "BiteMyShinyMetalAss!")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		typ     spectre.Type
		purpose spectre.Purpose
		counter uint32
		want    string
	}{
		{spectre.Maximum, spectre.Authentication, 1, "X@CPl2wOm0RgIWu#lC7/"},
		{spectre.Long, spectre.Authentication, 1, "Kozm3[FikkPidu"},
		{spectre.Medium, spectre.Authentication, 1, "KozMob2?"},
		{spectre.Short, spectre.Authentication, 1, "Koz3"},
		{spectre.Basic, spectre.Authentication, 1, "XCb3WQh7"},
		{spectre.PIN, spectre.Authentication, 1, "8333"},
		{spectre.Name, spectre.Authentication, 1, "kozmobibi"},
		{spectre.Phrase, spectre.Authentication, 1, "kozm bib kadduto pic"},
		{spectre.Maximum, spectre.Authentication, 2, "w1;yBPwvkliaDo^nKQfY"},
		{spectre.Name, spectre.Identification, 1, "rayjopera"},
		{spectre.Phrase, spectre.Recovery, 1, "gaj seqtabajo bewi"},
	} {
		got, err := spectre.Password(uk, "benderbrau.robot", tc.counter, tc.purpose, "", tc.typ)
		if err != nil {
			t.Fatal(err)
		}

		if got != tc.want {
			t.Errorf("%v/%v/%d: got %q, want %q", tc.typ, tc.purpose, tc.counter, got, tc.want)
		}
	}
}

func TestKeyContextChangesOutput(t *testing.T) {
	t.Parallel()

	uk, err := spectre.UserKey("dummy-user", "dummy master secret 0")
	if err != nil {
		t.Fatal(err)
	}

	a, _ := spectre.Password(uk, "example.com", 1, spectre.Recovery, "", spectre.Phrase)
	b, _ := spectre.Password(uk, "example.com", 1, spectre.Recovery, "mother", spectre.Phrase)
	c, _ := spectre.Password(uk, "example.com", 1, spectre.Recovery, "pet", spectre.Phrase)

	if a == b || b == c || a == c {
		t.Fatalf("key context must change the result: %q %q %q", a, b, c)
	}
}

func TestSiteNameIsPunycoded(t *testing.T) {
	t.Parallel()

	if got := spectre.NormalizeSite("bücher.example"); got != "xn--bcher-kva.example" {
		t.Fatalf("got %q", got)
	}

	if got := spectre.NormalizeSite("Example.COM"); got != "Example.COM" {
		t.Fatalf("ASCII site names must not change, got %q", got)
	}
}

func TestParseTypeAliases(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]spectre.Type{
		"maximum": spectre.Maximum, "max": spectre.Maximum, "x": spectre.Maximum,
		"long": spectre.Long, "l": spectre.Long,
		"medium": spectre.Medium, "m": spectre.Medium,
		"short": spectre.Short, "s": spectre.Short,
		"basic": spectre.Basic, "b": spectre.Basic,
		"pin": spectre.PIN, "i": spectre.PIN, "PIN": spectre.PIN,
		"name": spectre.Name, "n": spectre.Name,
		"phrase": spectre.Phrase, "p": spectre.Phrase,
	} {
		got, err := spectre.ParseType(in)
		if err != nil || got != want {
			t.Errorf("ParseType(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	if _, err := spectre.ParseType("nope"); err == nil {
		t.Error("expected an error for an unknown type")
	}
}

func TestKeyID(t *testing.T) {
	t.Parallel()

	uk, err := spectre.UserKey("dummy-user", "dummy master secret 0")
	if err != nil {
		t.Fatal(err)
	}

	id := spectre.KeyID(uk)
	if len(id) != 64 {
		t.Fatalf("key id must be 64 hex chars, got %q", id)
	}

	uk2, _ := spectre.UserKey("dummy-user", "dummy master secret 1")
	if spectre.KeyID(uk2) == id {
		t.Fatal("different secrets must give different key ids")
	}
}

func TestAlgorithmVersion(t *testing.T) {
	t.Parallel()

	// Changing derivation output requires bumping this.
	if spectre.Algorithm != "spectre-v3" {
		t.Fatalf("unexpected algorithm %q", spectre.Algorithm)
	}
}
