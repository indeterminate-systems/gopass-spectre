// Command gopass-spectre derives Spectre/Kaster passwords from settings kept
// in gopass. It never stores a derived password, and never takes the master
// secret as a command-line argument.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/indeterminate-systems/gopass-spectre/internal/app"
	"golang.org/x/term"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	a := app.Default(openStore, prompt)

	if err := a.Command().Run(ctx, os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		cancel()
		os.Exit(1) //nolint:gocritic
	}
}

func openStore(ctx context.Context) (app.Store, error) {
	return api.New(ctx) //nolint:wrapcheck
}

// prompt reads the master secret from the controlling terminal without echo.
func prompt(_ context.Context, p string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal to prompt for the master secret: use --secret-stdin or configure a secret entry")
	}
	defer tty.Close()

	fmt.Fprintf(tty, "%s: ", p)

	b, err := term.ReadPassword(int(tty.Fd()))

	fmt.Fprintln(tty)

	if err != nil {
		return "", fmt.Errorf("reading master secret: %w", err)
	}

	return string(b), nil
}
