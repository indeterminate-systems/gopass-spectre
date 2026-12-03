package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/indeterminate-systems/gopass-spectre/internal/meta"
	"github.com/indeterminate-systems/gopass-spectre/internal/nativemsg"
	"github.com/indeterminate-systems/gopass-spectre/spectre"
	"github.com/indeterminate-systems/gopass-spectre/spk1"
	"github.com/twpayne/go-pinentry/v4"
	"github.com/urfave/cli/v3"
)

// The browser host answers passkey requests for derived passkeys (spk1) and
// forwards the rest to gopass-jsonapi, which handles stored passkeys:
//
//   - passkeyCreate makes a derived passkey when S2 is set up and the config
//     doesn't say "passkeys: stored".
//   - passkeyQuery adds the derived passkeys of the site to what
//     gopass-jsonapi offers.
//   - passkeyGet signs with a derived passkey when the credential ID is an
//     spk1 one. Its key is derived again from the master secret and S2.
//
// The user is asked once per ceremony. Typing the master secret into the
// dialog is the consent and verifies the user (UV). With a secret entry, the
// user confirms a question instead, which is no verification. A site that
// requires verification always gets the dialog that asks for the secret.

// Message and response shapes, as gopass-jsonapi uses them.
type passkeyMessage struct {
	Origin       string            `json:"origin"`
	CrossOrigin  bool              `json:"cross_origin"`
	TopOrigin    string            `json:"top_origin"`
	Options      json.RawMessage   `json:"options"`
	CredentialID passkey.Base64URL `json:"credential_id"`
}

func (m passkeyMessage) origin() passkey.Origin {
	return passkey.Origin{Origin: m.Origin, CrossOrigin: m.CrossOrigin, TopOrigin: m.TopOrigin}
}

type passkeyCreateResponse struct {
	Entry      string                        `json:"entry"`
	Credential *passkey.RegistrationResponse `json:"credential"`
}

type passkeyCandidate struct {
	ID              passkey.Base64URL `json:"id"`
	Entry           string            `json:"entry"`
	UserName        string            `json:"user_name"`
	UserDisplayName string            `json:"user_display_name"`
}

type passkeyQueryResponse struct {
	Credentials []passkeyCandidate `json:"credentials"`
}

type passkeyGetResponse struct {
	Entry      string                          `json:"entry"`
	Credential *passkey.AuthenticationResponse `json:"credential"`
	Warning    string                          `json:"warning,omitempty"`
}

type passkeyErrorResponse struct {
	Error     string `json:"error"`
	ErrorName string `json:"error_name"`
	Fallback  bool   `json:"fallback"`
}

const (
	maxUserHandle   = 64
	credentialType  = "public-key"
	requireUV       = "required"
	crossPlatform   = "cross-platform"
	derivedNote     = " (derived)"
	unrecordedLabel = "derived passkey"
)

// hostPasskey answers or forwards one passkey request.
func (a *App) hostPasskey(ctx context.Context, cmd *cli.Command, typ string, body, frame []byte) error {
	var msg passkeyMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		return a.passkeyError(&passkey.Error{Name: passkey.TypeError, Err: fmt.Errorf("failed to unmarshal JSON message: %w", err)})
	}

	// A credential ID that isn't ours needs nothing from gopass-spectre.
	if typ == "passkeyGet" && !spk1.LooksLikeCredentialID(msg.CredentialID) {
		return a.Forward(ctx, frame, a.Stdin, a.Stdout)
	}

	m, store, done, err := a.openStore(ctx, cmd)
	if err != nil {
		return a.passkeyError(err)
	}
	defer done()

	cfg, err := m.Config(ctx)
	if err != nil {
		return a.passkeyError(err)
	}

	switch typ {
	case "passkeyCreate":
		if !cfg.DerivePasskeys() {
			return a.Forward(ctx, frame, a.Stdin, a.Stdout)
		}

		return a.passkeyCreate(ctx, m, store, cfg, msg)
	case "passkeyQuery":
		if cfg.S2Entry == "" {
			return a.Forward(ctx, frame, a.Stdin, a.Stdout)
		}

		return a.passkeyQuery(ctx, m, cfg, msg, frame)
	default:
		return a.passkeyGet(ctx, m, store, cfg, msg)
	}
}

func (a *App) passkeyError(err error) error {
	var pe *passkey.Error
	if !errors.As(err, &pe) {
		err = &passkey.Error{Name: passkey.NotAllowedError, Err: err}
	}

	return nativemsg.Write(a.Stdout, passkeyErrorResponse{ //nolint:wrapcheck
		Error:     err.Error(),
		ErrorName: string(passkey.NameOf(err)),
		Fallback:  passkey.IsFallback(err),
	})
}

func pkErr(name passkey.ErrorName, format string, args ...any) error {
	return &passkey.Error{Name: name, Err: fmt.Errorf(format, args...)}
}

// clientData validates the origin and returns the client data and RP ID.
func clientData(typ string, o passkey.Origin, rpID *string, challenge []byte) (passkey.ClientData, string, error) {
	if len(challenge) == 0 {
		return passkey.ClientData{}, "", pkErr(passkey.TypeError, "challenge is missing")
	}

	resolved, err := passkey.ResolveRPID(o.Origin, rpID)
	if err != nil {
		return passkey.ClientData{}, "", err //nolint:wrapcheck
	}

	cd := passkey.ClientData{Type: typ, Challenge: bytes.Clone(challenge), Origin: strings.TrimSuffix(o.Origin, "/")}

	if o.CrossOrigin {
		if _, err := passkey.ResolveRPID(o.TopOrigin, nil); err != nil {
			return passkey.ClientData{}, "", pkErr(passkey.NotAllowedError, "invalid top-level origin: %w", err)
		}

		cd.CrossOrigin, cd.TopOrigin = true, strings.TrimSuffix(o.TopOrigin, "/")
	}

	return cd, resolved, nil
}

// chooseAlgorithm returns the first algorithm the site accepts that spk1
// supports. With no list, WebAuthn's default (ES256 first) applies.
func chooseAlgorithm(params []passkey.CredentialParameter) (int, error) {
	if len(params) == 0 {
		return int(passkey.ES256), nil
	}

	for _, p := range params {
		if p.Type == credentialType && spk1.Supported(int(p.Alg)) {
			return int(p.Alg), nil
		}
	}

	return 0, &passkey.Error{Name: passkey.NotSupportedError, Err: fmt.Errorf("%w: none of the site's algorithms can be derived", passkey.ErrUnsuitable)}
}

// derived holds what a ceremony derived from the secrets.
type derived struct {
	root    *spk1.Root
	consent passkey.Consent
}

// unlock asks the user about the ceremony, and derives the root of the
// passkeys. Typing the master secret verifies the user; confirming with the
// secret taken from a secret entry doesn't.
func (a *App) unlock(ctx context.Context, store Store, cfg meta.Config, question string, uvRequired bool) (derived, error) {
	if cfg.User == "" {
		return derived{}, ErrNoUser
	}

	if cfg.KeyID == "" {
		return derived{}, errors.New("derived passkeys need the fingerprint of your master key: derive any password once with gopass-spectre first")
	}

	var (
		secret  string
		consent passkey.Consent
		err     error
	)

	if cfg.SecretEntry != "" && !uvRequired {
		if a.Confirm == nil {
			return derived{}, &passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: no way to ask the user", passkey.ErrDeclined)}
		}

		ok, err := a.Confirm(ctx, question)
		if err != nil {
			return derived{}, fmt.Errorf("asking for confirmation: %w", err)
		}

		if !ok {
			return derived{}, &passkey.Error{Name: passkey.NotAllowedError, Err: passkey.ErrDeclined}
		}

		if secret, err = a.hostSecret(ctx, store, cfg, ""); err != nil {
			return derived{}, err
		}

		consent = passkey.Consent{Present: true}
	} else {
		secret, err = a.AskSecret(ctx, question+"\n\nType your master secret to approve.")
		if err != nil {
			if pinentry.IsCancelled(err) {
				return derived{}, &passkey.Error{Name: passkey.NotAllowedError, Err: passkey.ErrDeclined}
			}

			return derived{}, err
		}

		if secret == "" {
			return derived{}, &passkey.Error{Name: passkey.NotAllowedError, Err: passkey.ErrDeclined}
		}

		consent = passkey.Consent{Present: true, Verified: true}
	}

	userKey, err := spectre.UserKey(cfg.User, secret)
	if err != nil {
		return derived{}, err //nolint:wrapcheck
	}
	defer clear(userKey)

	if spectre.KeyID(userKey) != cfg.KeyID {
		return derived{}, ErrKeyMismatch
	}

	root, err := newRoot(ctx, store, cfg, userKey)
	if err != nil {
		return derived{}, err
	}

	return derived{root: root, consent: consent}, nil
}

func (a *App) passkeyCreate(ctx context.Context, m *meta.Meta, store Store, cfg meta.Config, msg passkeyMessage) error {
	var opts passkey.CreationOptions
	if err := json.Unmarshal(msg.Options, &opts); err != nil {
		return a.passkeyError(pkErr(passkey.TypeError, "bad options: %w", err))
	}

	if len(opts.User.ID) == 0 || len(opts.User.ID) > maxUserHandle {
		return a.passkeyError(pkErr(passkey.TypeError, "user handle must have 1 to %d bytes", maxUserHandle))
	}

	cd, rpID, err := clientData("webauthn.create", msg.origin(), opts.RP.ID, opts.Challenge)
	if err != nil {
		return a.passkeyError(err)
	}

	alg, err := chooseAlgorithm(opts.PubKeyCredParams)
	if err != nil {
		return a.passkeyError(err)
	}

	sel := passkey.AuthenticatorSelection{}
	if opts.AuthenticatorSelection != nil {
		sel = *opts.AuthenticatorSelection
	}

	if sel.AuthenticatorAttachment == crossPlatform {
		return a.passkeyError(&passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: the site asked for a roaming authenticator", passkey.ErrUnsuitable)})
	}

	q := fmt.Sprintf("Create a derived passkey for %s at %s?\n\n%s", displayName(opts.User.Name, opts.User.DisplayName), rpID, requestedBy(cd))

	d, err := a.unlock(ctx, store, cfg, q, sel.UserVerification == requireUV)
	if err != nil {
		return a.passkeyError(err)
	}
	defer d.root.Wipe()

	// A credential the site excludes is reported only after the user agreed.
	records, _ := m.Passkeys(ctx, rpID)

	for _, ex := range opts.ExcludeCredentials {
		if ex.Type != credentialType {
			continue
		}

		_, _, oerr := d.root.Open(rpID, ex.ID)
		if oerr == nil || slices.ContainsFunc(records, func(p meta.Passkey) bool { return bytes.Equal(p.CredentialID, ex.ID) }) {
			return a.passkeyError(pkErr(passkey.InvalidStateError, "this account already has a derived passkey at %s", rpID))
		}
	}

	id, err := d.root.NewCredentialID(rpID, alg, rand.Reader)
	if err != nil {
		return a.passkeyError(err)
	}

	key, err := d.root.Key(rpID, id[1:1+spk1.NonceSize], alg)
	if err != nil {
		return a.passkeyError(err)
	}

	cred := &passkey.Credential{
		ID: id, RPID: rpID, UserHandle: bytes.Clone(opts.User.ID),
		UserName: opts.User.Name, UserDisplayName: opts.User.DisplayName,
		Key: key, BackupEligible: true, BackupState: true, Created: time.Now().UTC(),
	}

	att, err := cred.Attest(d.consent)
	if err != nil {
		return a.passkeyError(err)
	}

	pub, err := cred.PublicKey()
	if err != nil {
		return a.passkeyError(err)
	}

	// The record is written before the site learns about the passkey, so a
	// discoverable sign-in finds it.
	entry, err := m.SavePasskey(ctx, meta.Passkey{
		RPID: rpID, CredentialID: id, UserHandle: cred.UserHandle, UserName: cred.UserName,
		DisplayName: cred.UserDisplayName, Alg: alg, S2ID: cfg.S2ID, Created: cred.Created,
	})
	if err != nil {
		return a.passkeyError(pkErr(passkey.UnknownError, "failed to store the passkey record: %w", err))
	}

	results := map[string]any{}
	if string(opts.Extensions["credProps"]) == "true" {
		results["credProps"] = map[string]any{"rk": true}
	}

	return nativemsg.Write(a.Stdout, passkeyCreateResponse{ //nolint:wrapcheck
		Entry: entry,
		Credential: &passkey.RegistrationResponse{
			ID:    passkey.Base64URL(id).String(),
			RawID: id,
			Response: passkey.AttestationResponse{
				ClientDataJSON:     cd.JSON(),
				AuthenticatorData:  att.AuthenticatorData,
				Transports:         []string{"internal"},
				PublicKey:          pub,
				PublicKeyAlgorithm: passkey.Algorithm(alg),
				AttestationObject:  att.Object,
			},
			AuthenticatorAttachment: "platform",
			ClientExtensionResults:  results,
			Type:                    credentialType,
		},
	})
}

// passkeyQuery offers the derived passkeys of the site together with the
// stored ones gopass-jsonapi finds. Nothing is decrypted but the records.
func (a *App) passkeyQuery(ctx context.Context, m *meta.Meta, _ meta.Config, msg passkeyMessage, frame []byte) error {
	var opts passkey.RequestOptions
	if err := json.Unmarshal(msg.Options, &opts); err != nil {
		return a.passkeyError(pkErr(passkey.TypeError, "bad options: %w", err))
	}

	_, rpID, err := clientData("webauthn.get", msg.origin(), opts.RPID, opts.Challenge)
	if err != nil {
		return a.passkeyError(err)
	}

	ours := derivedCandidates(ctx, m, rpID, opts.AllowCredentials)

	// gopass-jsonapi gets the request alone: it reads until its input ends,
	// and the browser doesn't end it before it has the answer.
	var buf bytes.Buffer
	if err := a.Forward(ctx, frame, bytes.NewReader(nil), &buf); err != nil && len(ours) == 0 {
		return err
	}

	if len(ours) == 0 {
		_, err := a.Stdout.Write(buf.Bytes())

		return err //nolint:wrapcheck
	}

	// gopass-jsonapi's stored passkeys come first, then the derived ones.
	var theirs passkeyQueryResponse
	if body, _, err := nativemsg.Read(bytes.NewReader(buf.Bytes())); err == nil {
		_ = json.Unmarshal(body, &theirs)
	}

	all := theirs.Credentials
	for _, c := range ours {
		if !slices.ContainsFunc(all, func(o passkeyCandidate) bool { return bytes.Equal(o.ID, c.ID) }) {
			all = append(all, c)
		}
	}

	return nativemsg.Write(a.Stdout, passkeyQueryResponse{Credentials: all}) //nolint:wrapcheck
}

// derivedCandidates lists the recorded derived passkeys of the site and, if
// the site names the credentials it allows, the spk1 ones among them that
// have no record (a passkey derived again after its record was lost).
func derivedCandidates(ctx context.Context, m *meta.Meta, rpID string, allowed []passkey.CredentialDescriptor) []passkeyCandidate {
	records, _ := m.Passkeys(ctx, rpID)

	var out []passkeyCandidate

	isAllowed := func(id []byte) bool {
		return len(allowed) == 0 || slices.ContainsFunc(allowed, func(d passkey.CredentialDescriptor) bool {
			return d.Type == credentialType && bytes.Equal(d.ID, id)
		})
	}

	for _, p := range records {
		if isAllowed(p.CredentialID) {
			out = append(out, passkeyCandidate{
				ID: p.CredentialID, Entry: p.Entry, UserName: p.UserName,
				UserDisplayName: p.Label() + derivedNote,
			})
		}
	}

	for _, d := range allowed {
		if d.Type != credentialType || !spk1.LooksLikeCredentialID(d.ID) {
			continue
		}

		if !slices.ContainsFunc(out, func(c passkeyCandidate) bool { return bytes.Equal(c.ID, d.ID) }) {
			out = append(out, passkeyCandidate{ID: bytes.Clone(d.ID), UserDisplayName: unrecordedLabel + derivedNote})
		}
	}

	return out
}

func (a *App) passkeyGet(ctx context.Context, m *meta.Meta, store Store, cfg meta.Config, msg passkeyMessage) error {
	var opts passkey.RequestOptions
	if err := json.Unmarshal(msg.Options, &opts); err != nil {
		return a.passkeyError(pkErr(passkey.TypeError, "bad options: %w", err))
	}

	cd, rpID, err := clientData("webauthn.get", msg.origin(), opts.RPID, opts.Challenge)
	if err != nil {
		return a.passkeyError(err)
	}

	if cfg.S2Entry == "" {
		return a.passkeyError(&passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: %w", passkey.ErrNoCredentials, ErrNoS2)})
	}

	if len(opts.AllowCredentials) > 0 && !slices.ContainsFunc(opts.AllowCredentials, func(d passkey.CredentialDescriptor) bool {
		return d.Type == credentialType && bytes.Equal(d.ID, msg.CredentialID)
	}) {
		return a.passkeyError(&passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: the site doesn't allow this passkey", passkey.ErrNoCredentials)})
	}

	var rec *meta.Passkey

	records, _ := m.Passkeys(ctx, rpID)
	if i := slices.IndexFunc(records, func(p meta.Passkey) bool { return bytes.Equal(p.CredentialID, msg.CredentialID) }); i >= 0 {
		rec = &records[i]
	}

	who := unrecordedLabel
	if rec != nil {
		who = rec.Label()
	}

	q := fmt.Sprintf("Sign in to %s as %s with a derived passkey?\n\n%s", rpID, displayName(who, ""), requestedBy(cd))

	d, err := a.unlock(ctx, store, cfg, q, opts.UserVerification == requireUV)
	if err != nil {
		return a.passkeyError(err)
	}
	defer d.root.Wipe()

	nonce, alg, err := d.root.Open(rpID, msg.CredentialID)
	if err != nil {
		return a.passkeyError(&passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: the credential ID wasn't made with this master secret and S2 for %s", passkey.ErrNoCredentials, rpID)})
	}

	key, err := d.root.Key(rpID, nonce, alg)
	if err != nil {
		return a.passkeyError(err)
	}

	if opts.UserVerification == requireUV && !d.consent.Verified {
		return a.passkeyError(&passkey.Error{Name: passkey.NotAllowedError, Err: fmt.Errorf("%w: the site requires user verification", passkey.ErrUnsuitable)})
	}

	// A passkey derived again without its record has no user handle. The
	// placeholder satisfies gopass's checks; it is neither signed nor sent.
	cred := &passkey.Credential{
		ID: bytes.Clone(msg.CredentialID), RPID: rpID, UserHandle: []byte{0}, Key: key,
		BackupEligible: true, BackupState: true,
	}
	resp := passkeyGetResponse{
		Entry:   "spk1:" + rpID,
		Warning: "this derived passkey has no record in gopass; sign-ins that don't name it (username-less) won't find it",
	}

	if rec != nil && len(rec.UserHandle) > 0 {
		cred.UserHandle, cred.UserName, cred.UserDisplayName = rec.UserHandle, rec.UserName, rec.DisplayName
		resp.Entry, resp.Warning = rec.Entry, ""
	}

	assertion, err := cred.Assert(cd.Hash(), d.consent)
	if err != nil {
		return a.passkeyError(pkErr(passkey.UnknownError, "%w", err))
	}

	resp.Credential = &passkey.AuthenticationResponse{
		ID:    passkey.Base64URL(cred.ID).String(),
		RawID: cred.ID,
		Response: passkey.AssertionResponse{
			ClientDataJSON:    cd.JSON(),
			AuthenticatorData: assertion.AuthenticatorData,
			Signature:         assertion.Signature,
		},
		AuthenticatorAttachment: "platform",
		ClientExtensionResults:  map[string]any{},
		Type:                    credentialType,
	}

	if resp.Warning == "" {
		resp.Credential.Response.UserHandle = rec.UserHandle
	}

	return nativemsg.Write(a.Stdout, resp) //nolint:wrapcheck
}

func requestedBy(cd passkey.ClientData) string {
	s := "Requested by " + cd.Origin
	if cd.CrossOrigin {
		s += ", embedded in " + cd.TopOrigin
	}

	return s
}

// displayName prepares a name a site chose for a dialog: one line, short,
// quoted.
func displayName(name, fallback string) string {
	if strings.TrimSpace(name) == "" {
		name = fallback
	}

	name = strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || !unicode.IsPrint(r)
	}), " ")

	if r := []rune(name); len(r) > 64 {
		name = string(r[:64]) + "…"
	}

	return `"` + strings.ReplaceAll(name, `"`, `'`) + `"`
}

// pinentryConfirm asks a yes/no question with the pinentry GnuPG uses.
func pinentryConfirm(_ context.Context, desc string) (bool, error) {
	client, err := pinentry.NewClient(
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithTitle("gopass-spectre"),
		pinentry.WithDesc(desc),
		pinentry.WithOK("Confirm"),
		pinentry.WithCancel("Cancel"),
	)
	if err != nil {
		return false, fmt.Errorf("starting pinentry: %w", err)
	}
	defer client.Close()

	ok, err := client.Confirm("")
	if err != nil {
		if pinentry.IsCancelled(err) {
			return false, nil
		}

		var ae *pinentry.AssuanError
		if errors.As(err, &ae) && ae.Code == assuanNotConfirmed {
			return false, nil
		}

		return false, fmt.Errorf("pinentry: %w", err)
	}

	return ok, nil
}

// assuanNotConfirmed is the code of a pinentry question answered with no.
const assuanNotConfirmed = 83886194
