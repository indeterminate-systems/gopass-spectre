package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
	"github.com/indeterminate-systems/gopass-spectre/internal/nativemsg"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/twpayne/go-pinentry/v4"
	"github.com/urfave/cli/v3"
)

// browserClipTimeout matches gopass-jsonapi's copyToClipboard.
const browserClipTimeout = 30

type hostRequest struct {
	Type  string `json:"type"`
	Entry string `json:"entry"`
	Key   string `json:"key"`
}

type loginResponse struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type statusResponse struct {
	Status string `json:"status"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// listen serves one native message, as gopass-jsonapi does. Requests for
// spectre site entries that need the password are answered here, with a
// derived password. Passkey requests are answered here when they concern a
// derived passkey (see passkey.go). Everything else goes to gopass-jsonapi
// unchanged.
func (a *App) listen(ctx context.Context, cmd *cli.Command) error {
	body, frame, err := nativemsg.Read(a.Stdin)
	if errors.Is(err, io.EOF) {
		return nil
	}

	if err != nil {
		return nativemsg.Write(a.Stdout, errorResponse{Error: err.Error()})
	}

	var req hostRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nativemsg.Write(a.Stdout, errorResponse{Error: "failed to unmarshal JSON message: " + err.Error()})
	}

	site, ours := meta.New(nil, cmd.String("prefix")).SiteOfEntry(req.Entry)

	switch {
	case ours && req.Type == "getLogin":
		resp, err := a.hostLogin(ctx, cmd, site)
		if err != nil {
			return nativemsg.Write(a.Stdout, errorResponse{Error: err.Error()})
		}

		return nativemsg.Write(a.Stdout, resp)
	case ours && req.Type == "copyToClipboard" && req.Key == "":
		resp, err := a.hostLogin(ctx, cmd, site)
		if err != nil {
			return nativemsg.Write(a.Stdout, errorResponse{Error: err.Error()})
		}

		if err := a.Copy(ctx, req.Entry, []byte(resp.Password), browserClipTimeout); err != nil {
			return nativemsg.Write(a.Stdout, errorResponse{Error: "failed to copy to clipboard: " + err.Error()})
		}

		return nativemsg.Write(a.Stdout, statusResponse{Status: "ok"})
	case req.Type == "passkeyCreate" || req.Type == "passkeyQuery" || req.Type == "passkeyGet":
		return a.hostPasskey(ctx, cmd, req.Type, body, frame)
	case ours && req.Type == "getData":
		// Answered here: gopass-jsonapi would compute a bogus "current_totp"
		// from the empty password line of a site entry.
		data, err := a.hostData(ctx, cmd, req.Entry)
		if err != nil {
			return nativemsg.Write(a.Stdout, errorResponse{Error: err.Error()})
		}

		return nativemsg.Write(a.Stdout, data)
	default:
		return a.Forward(ctx, frame, a.Stdin, a.Stdout)
	}
}

func (a *App) hostLogin(ctx context.Context, cmd *cli.Command, site string) (loginResponse, error) {
	m, store, done, err := a.openStore(ctx, cmd)
	if err != nil {
		return loginResponse{}, err
	}
	defer done()

	cfg, err := m.Config(ctx)
	if err != nil {
		return loginResponse{}, err
	}

	st, found, err := m.Site(ctx, site)
	if err != nil {
		return loginResponse{}, err
	}

	if !found {
		return loginResponse{}, fmt.Errorf("no spectre settings for %s", site)
	}

	user := st.User
	if user == "" {
		user = cfg.User
	}

	if user == "" {
		return loginResponse{}, ErrNoUser
	}

	secret, err := a.hostSecret(ctx, store, cfg, site)
	if err != nil {
		return loginResponse{}, err
	}

	userKey, err := spectre.UserKey(user, secret)
	if err != nil {
		return loginResponse{}, err
	}
	defer clear(userKey)

	if cfg.KeyID != "" && user == cfg.User && spectre.KeyID(userKey) != cfg.KeyID {
		return loginResponse{}, ErrKeyMismatch
	}

	siteKey, err := siteUserKey(ctx, store, cfg, st, userKey)
	if err != nil {
		return loginResponse{}, err
	}
	defer clear(siteKey)

	pw, err := spectre.Password(siteKey, site, st.Counter, spectre.Authentication, "", st.Type)
	if err != nil {
		return loginResponse{}, err
	}

	login := st.Login
	if login == meta.LoginDerived {
		if login, err = spectre.Password(siteKey, site, st.Counter, spectre.Identification, "", st.LoginType); err != nil {
			return loginResponse{}, err
		}
	}

	return loginResponse{Username: login, Password: pw}, nil
}

func (a *App) hostData(ctx context.Context, cmd *cli.Command, entry string) (map[string]string, error) {
	_, store, done, err := a.openStore(ctx, cmd)
	if err != nil {
		return nil, err
	}
	defer done()

	sec, err := store.Get(ctx, entry, "latest")
	if err != nil {
		return nil, fmt.Errorf("failed to get secret: %w", err)
	}

	data := map[string]string{}

	for _, k := range sec.Keys() {
		if v, ok := sec.Get(k); ok {
			data[k] = v
		}
	}

	return data, nil
}

func (a *App) hostSecret(ctx context.Context, store Store, cfg meta.Config, site string) (string, error) {
	if cfg.SecretEntry != "" {
		sec, err := store.Get(ctx, cfg.SecretEntry, "latest")
		if err != nil {
			return "", fmt.Errorf("reading master secret entry %s: %w", cfg.SecretEntry, err)
		}

		if sec.Password() == "" {
			return "", fmt.Errorf("master secret entry %s has an empty password", cfg.SecretEntry)
		}

		return sec.Password(), nil
	}

	s, err := a.AskSecret(ctx, fmt.Sprintf("Master secret to derive the password for %s", site))
	if err != nil {
		return "", err
	}

	if s == "" {
		return "", errors.New("empty master secret")
	}

	return s, nil
}

// pinentrySecret asks for the master secret with the pinentry that GnuPG uses.
func pinentrySecret(_ context.Context, desc string) (string, error) {
	client, err := pinentry.NewClient(
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithTitle("gopass-spectre"),
		pinentry.WithDesc(desc),
		pinentry.WithPrompt("Master secret:"),
		pinentry.WithOK("Derive"),
		pinentry.WithCancel("Cancel"),
	)
	if err != nil {
		return "", fmt.Errorf("starting pinentry: %w", err)
	}
	defer client.Close()

	res, err := client.GetPIN()
	if err != nil {
		return "", fmt.Errorf("pinentry: %w", err)
	}

	return res.PIN, nil
}

// forwardToJSONAPI runs "gopass-jsonapi listen" with the message that was
// already read, followed by the rest of the input (gopass-jsonapi watches it
// to notice a browser that disconnects during a passkey ceremony).
func forwardToJSONAPI(ctx context.Context, frame []byte, rest io.Reader, out io.Writer) error {
	bin := os.Getenv("GOPASS_SPECTRE_JSONAPI")
	if bin == "" {
		bin = "gopass-jsonapi"
	}

	c := exec.CommandContext(ctx, bin, "listen")
	c.Stdin = io.MultiReader(bytesReader(frame), rest)
	c.Stdout = out
	c.Stderr = os.Stderr

	if err := c.Run(); err != nil {
		return fmt.Errorf("running %s listen: %w", bin, err)
	}

	return nil
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
