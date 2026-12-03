package rules_test

import (
	"testing"

	"github.com/gopasspw/gopass/pkg/pwgen/pwrules"
	"github.com/indeterminate-systems/gopass-spectre/internal/rules"
)

func TestCheck(t *testing.T) {
	t.Parallel()

	r := pwrules.Rule{Minlen: 8, Maxlen: 12, Required: []string{"digit", "lower", "upper"}}

	if p := rules.Check(r, "Abcdefg1"); len(p) != 0 {
		t.Fatalf("expected no problems, got %v", p)
	}

	if p := rules.Check(r, "abc"); len(p) == 0 {
		t.Fatal("expected problems for a short password without digit and upper")
	}

	if p := rules.Check(r, "Abcdefghijklm1"); len(p) == 0 {
		t.Fatal("expected a too-long problem")
	}
}

func TestCheckAllowedSet(t *testing.T) {
	t.Parallel()

	// Only letters and digits allowed: symbols must be flagged.
	r := pwrules.Rule{Minlen: 4, Required: []string{"digit"}, Allowed: []string{"lower", "upper"}}

	if p := rules.Check(r, "Ab1d"); len(p) != 0 {
		t.Fatalf("expected no problems, got %v", p)
	}

	if p := rules.Check(r, "Ab1#"); len(p) == 0 {
		t.Fatal("expected a problem for a disallowed symbol")
	}

	// Bracketed sets.
	r = pwrules.Rule{Required: []string{"[!#$]", "digit"}, Allowed: []string{"lower"}}
	if p := rules.Check(r, "ab1!"); len(p) != 0 {
		t.Fatalf("expected no problems, got %v", p)
	}

	if p := rules.Check(r, "ab1@"); len(p) == 0 {
		t.Fatal("@ is not in the allowed set")
	}
}

func TestCheckMaxConsecutive(t *testing.T) {
	t.Parallel()

	r := pwrules.Rule{Maxconsec: 2}
	if p := rules.Check(r, "aaab"); len(p) == 0 {
		t.Fatal("expected a consecutive-characters problem")
	}

	if p := rules.Check(r, "aabb"); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
}
