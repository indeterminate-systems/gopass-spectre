// Package rules checks a derived password against Apple's password rules
// (github.com/apple/password-manager-resources), as embedded in gopass.
// It only advises. It never changes a derived password.
package rules

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/gopasspw/gopass/pkg/pwgen/pwrules"
)

// Lookup returns the rule for a site, if Apple's list has one.
func Lookup(ctx context.Context, site string) (pwrules.Rule, bool) {
	return pwrules.LookupRule(ctx, strings.ToLower(site))
}

// special is Apple's "special" class: ASCII printable, not alphanumeric.
const special = "-~!@#$%^&*_+=`|(){}[:;\"'<>,.?] /\\"

func class(name string) (func(rune) bool, bool) {
	switch name {
	case "upper":
		return func(r rune) bool { return r >= 'A' && r <= 'Z' }, true
	case "lower":
		return func(r rune) bool { return r >= 'a' && r <= 'z' }, true
	case "digit":
		return func(r rune) bool { return r >= '0' && r <= '9' }, true
	case "special":
		return func(r rune) bool { return strings.ContainsRune(special, r) }, true
	case "ascii-printable":
		return func(r rune) bool { return r >= 0x20 && r < 0x7f }, true
	case "unicode":
		return unicode.IsPrint, true
	}

	if len(name) >= 2 && name[0] == '[' && name[len(name)-1] == ']' {
		set := name[1 : len(name)-1]

		return func(r rune) bool { return strings.ContainsRune(set, r) }, true
	}

	return nil, false
}

// Check returns the ways pw breaks rule r. Classes it can't parse are skipped.
func Check(r pwrules.Rule, pw string) []string {
	var problems []string

	n := len([]rune(pw))

	if r.Minlen > 0 && n < r.Minlen {
		problems = append(problems, fmt.Sprintf("shorter than %d characters", r.Minlen))
	}

	if r.Maxlen > 0 && n > r.Maxlen {
		problems = append(problems, fmt.Sprintf("longer than %d characters", r.Maxlen))
	}

	var allowed []func(rune) bool

	for _, name := range r.Required {
		fn, ok := class(name)
		if !ok {
			continue
		}

		allowed = append(allowed, fn)

		if !strings.ContainsFunc(pw, fn) {
			problems = append(problems, "missing a required "+name+" character")
		}
	}

	for _, name := range r.Allowed {
		if fn, ok := class(name); ok {
			allowed = append(allowed, fn)
		}
	}

	if len(allowed) > 0 {
		for _, c := range pw {
			ok := false

			for _, fn := range allowed {
				if fn(c) {
					ok = true

					break
				}
			}

			if !ok {
				problems = append(problems, fmt.Sprintf("contains %q, which the site doesn't allow", c))

				break
			}
		}
	}

	if r.Maxconsec > 0 {
		run, prev := 0, rune(-1)

		for _, c := range pw {
			if c == prev {
				run++
			} else {
				run, prev = 1, c
			}

			if run > r.Maxconsec {
				problems = append(problems, fmt.Sprintf("repeats a character more than %d times in a row", r.Maxconsec))

				break
			}
		}
	}

	return problems
}
