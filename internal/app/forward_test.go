package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestForwardToJSONAPI runs the real forwarder against a stand-in for
// gopass-jsonapi that echoes its arguments and input.
func TestForwardToJSONAPI(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-jsonapi")

	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s:' \"$1\"\ncat\n"), 0o700); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	t.Setenv("GOPASS_SPECTRE_JSONAPI", fake)

	var out bytes.Buffer
	if err := forwardToJSONAPI(context.Background(), []byte("FRAME"), strings.NewReader("REST"), &out); err != nil {
		t.Fatal(err)
	}

	if out.String() != "listen:FRAMEREST" {
		t.Fatalf("got %q", out.String())
	}
}
