package spectre

import (
	"fmt"
	"strings"
)

// Type is a template result type.
type Type int

// Template result types. The zero value is Maximum, Kaster's default.
const (
	Maximum Type = iota
	Long
	Medium
	Short
	Basic
	PIN
	Name
	Phrase
)

var typeNames = map[Type]string{
	Maximum: "maximum", Long: "long", Medium: "medium", Short: "short",
	Basic: "basic", PIN: "pin", Name: "name", Phrase: "phrase",
}

// Types lists all types in display order.
func Types() []Type {
	return []Type{Maximum, Long, Medium, Short, Basic, PIN, Name, Phrase}
}

func (t Type) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}

	return fmt.Sprintf("Type(%d)", int(t))
}

// ParseType parses a type name or Spectre abbreviation (x, l, m, s, b, i, n, p).
func ParseType(s string) (Type, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "maximum", "max", "x":
		return Maximum, nil
	case "long", "l":
		return Long, nil
	case "medium", "med", "m":
		return Medium, nil
	case "short", "s":
		return Short, nil
	case "basic", "b":
		return Basic, nil
	case "pin", "i":
		return PIN, nil
	case "name", "n":
		return Name, nil
	case "phrase", "p":
		return Phrase, nil
	default:
		return 0, fmt.Errorf("%w: unknown type %q (maximum, long, medium, short, basic, pin, name, phrase)", ErrBadInput, s)
	}
}

func (t Type) templates() ([]string, error) {
	tpl, ok := templates[t]
	if !ok {
		return nil, fmt.Errorf("%w: unknown type %d", ErrBadInput, int(t))
	}

	return tpl, nil
}

var templates = map[Type][]string{
	Maximum: {"anoxxxxxxxxxxxxxxxxx", "axxxxxxxxxxxxxxxxxno"},
	Long: {
		"CvcvnoCvcvCvcv", "CvcvCvcvnoCvcv", "CvcvCvcvCvcvno",
		"CvccnoCvcvCvcv", "CvccCvcvnoCvcv", "CvccCvcvCvcvno",
		"CvcvnoCvccCvcv", "CvcvCvccnoCvcv", "CvcvCvccCvcvno",
		"CvcvnoCvcvCvcc", "CvcvCvcvnoCvcc", "CvcvCvcvCvccno",
		"CvccnoCvccCvcv", "CvccCvccnoCvcv", "CvccCvccCvcvno",
		"CvcvnoCvccCvcc", "CvcvCvccnoCvcc", "CvcvCvccCvccno",
		"CvccnoCvcvCvcc", "CvccCvcvnoCvcc", "CvccCvcvCvccno",
	},
	Medium: {"CvcnoCvc", "CvcCvcno"},
	Short:  {"Cvcn"},
	Basic:  {"aaanaaan", "aannaaan", "aaannaaa"},
	PIN:    {"nnnn"},
	Name:   {"cvccvcvcv"},
	Phrase: {"cvcc cvc cvccvcv cvc", "cvc cvccvcvcv cvcv", "cv cvccv cvc cvcvccv"},
}

var characterClasses = map[byte]string{
	'V': "AEIOU",
	'C': "BCDFGHJKLMNPQRSTVWXYZ",
	'v': "aeiou",
	'c': "bcdfghjklmnpqrstvwxyz",
	'A': "AEIOUBCDFGHJKLMNPQRSTVWXYZ",
	'a': "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz",
	'n': "0123456789",
	'o': "@&%?,=[]_:-+*$#!'^~;()/.",
	'x': "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz0123456789!@#$%^&*()",
	' ': " ",
}
