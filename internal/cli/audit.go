package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dyokto/omega/internal/server/storage"
)

// Exit codes of `omega audit verify`, so a cron job or CI step can tell
// a broken chain from a check that could not run.
const (
	auditExitBroken      = 1
	auditExitNotVerified = 2
)

// ExitError carries the process exit code for an error. main exits with
// Code; any other error exits 1.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

func notVerified(err error) error {
	var ee *ExitError
	if err == nil || errors.As(err, &ee) {
		return err
	}
	return &ExitError{Code: auditExitNotVerified, Err: err}
}

// auditVerifyResult is the GET /v1/audit/verify response, plus the rows
// at the break when there is one.
type auditVerifyResult struct {
	Valid       bool                 `json:"valid"`
	FirstBadSeq int64                `json:"first_bad_seq"`
	Reason      string               `json:"reason,omitempty"`
	Truncated   bool                 `json:"truncated"`
	Count       int64                `json:"count"`
	HeadHash    string               `json:"head_hash"`
	FromSeq     int64                `json:"from_seq,omitempty"`
	Rows        []storage.AuditEvent `json:"rows,omitempty"`
}

type auditVerifyOpts struct {
	pc            policyClient
	db            string
	keyFile       string
	expectedHead  string
	expectedCount int64
	fromSeq       int64
	fromHash      string
}

func newAuditCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect the audit hash chain",
	}
	cmd.AddCommand(newAuditVerifyCommand(), newAuditReplayCommand())
	return cmd
}

func newAuditVerifyCommand() *cobra.Command {
	o := &auditVerifyOpts{}
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify the audit hash chain, through the server or directly in its database",
		Long: `Verify the audit hash chain.

By default it asks the control plane (GET /v1/audit/verify). With --db it
opens the server's database read-only and walks the chain itself, which
works while the server is down and on a copy kept as evidence; a keyed
chain then needs --audit-hmac-key-file.

The result is printed as JSON. When the chain is broken it includes the
row at first_bad_seq and the row before it, if that row still exists.

Exit status: 0 the chain verifies; 1 it is broken or truncated below
the anchor; 2 it could not be verified (bad flags, connection or
database error, or a keyed row and no keyring). See docs/audit.md.`,
		Args: func(c *cobra.Command, args []string) error {
			return notVerified(cobra.NoArgs(c, args))
		},
		RunE: func(c *cobra.Command, _ []string) error {
			return notVerified(runAuditVerify(c, o))
		},
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return notVerified(err) })
	f := cmd.Flags()
	f.StringVar(&o.pc.server, "server", "http://127.0.0.1:8080", "control plane HTTP base URL")
	f.StringVar(&o.pc.serverCA, "server-ca", "", "CA bundle (PEM) that verifies the control plane's certificate")
	f.StringVar(&o.pc.cert, "client-cert", "", "client certificate (PEM) with a SPIFFE ID, presented over mTLS; a --require-auth server needs it")
	f.StringVar(&o.pc.key, "client-key", "", "private key (PEM) of --client-cert")
	f.StringVar(&o.db, "db", "", "verify directly in this database (a SQLite path or postgres:// DSN), opened read-only, instead of asking --server")
	f.StringVar(&o.keyFile, "audit-hmac-key-file", "", "with --db: the server's audit keyring, needed to verify keyed rows")
	f.StringVar(&o.expectedHead, "expected-head", "", "head_hash of a published checkpoint; with --expected-count, report truncation below it")
	f.Int64Var(&o.expectedCount, "expected-count", -1, "count of a published checkpoint; with --expected-head")
	f.Int64Var(&o.fromSeq, "from-seq", 0, "start after this row instead of at genesis (with --from-hash), e.g. a recorded break")
	f.StringVar(&o.fromHash, "from-hash", "", "the hash stored for row --from-seq")
	return cmd
}

func runAuditVerify(c *cobra.Command, o *auditVerifyOpts) error {
	if (o.expectedHead != "") != (o.expectedCount >= 0) {
		return errors.New("--expected-head and --expected-count must be set together")
	}
	if (o.fromHash != "") != (o.fromSeq != 0) {
		return errors.New("--from-seq and --from-hash must be set together")
	}
	if o.fromHash != "" && o.fromSeq < 1 {
		return errors.New("--from-seq must be positive")
	}
	var (
		res *auditVerifyResult
		err error
	)
	if o.db != "" {
		for _, name := range []string{"server", "server-ca", "client-cert", "client-key"} {
			if c.Flags().Changed(name) {
				return fmt.Errorf("--db and --%s contradict each other: --db verifies without the server", name)
			}
		}
		res, err = verifyAuditInStore(c.Context(), o)
	} else {
		if o.keyFile != "" {
			return errors.New("--audit-hmac-key-file needs --db; the server verifies with its own keyring")
		}
		res, err = verifyAuditOnServer(o)
	}
	if err != nil {
		return err
	}
	res.FromSeq = o.fromSeq
	if err := printJSONTo(c.OutOrStdout(), res); err != nil {
		return err
	}
	switch {
	case res.FirstBadSeq != 0 && res.Reason == storage.AuditBreakUnknownKey && o.db != "" && o.keyFile == "":
		keyID := ""
		for _, r := range res.Rows {
			if r.Seq == res.FirstBadSeq {
				keyID = r.KeyID
			}
		}
		return fmt.Errorf("row %d is keyed (key_id %q): pass the server's --audit-hmac-key-file to verify it", res.FirstBadSeq, keyID)
	case res.Reason == storage.AuditBreakCheckpoint:
		return &ExitError{Code: auditExitBroken, Err: fmt.Errorf("row %d is not stored with --from-hash: wrong checkpoint, or the row was deleted or rewritten since", res.FirstBadSeq)}
	case res.FirstBadSeq != 0:
		return &ExitError{Code: auditExitBroken, Err: fmt.Errorf("audit chain broken at seq %d (%s)", res.FirstBadSeq, res.Reason)}
	case res.Truncated:
		return &ExitError{Code: auditExitBroken, Err: errors.New("audit chain truncated: it no longer holds the checkpoint's head or count")}
	case !res.Valid:
		return &ExitError{Code: auditExitBroken, Err: errors.New("audit chain did not verify")}
	}
	return nil
}

func verifyAuditInStore(ctx context.Context, o *auditVerifyOpts) (*auditVerifyResult, error) {
	store, err := storage.OpenReadOnly(o.db)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if o.keyFile != "" {
		kr, err := storage.LoadAuditKeyring(o.keyFile)
		if err != nil {
			return nil, fmt.Errorf("audit-hmac-key-file: %w", err)
		}
		store.UseAuditKeyring(kr)
	}
	var (
		from   *storage.AuditCheckpoint
		anchor *storage.AuditAnchor
	)
	if o.fromHash != "" {
		from = &storage.AuditCheckpoint{Seq: o.fromSeq, Hash: o.fromHash}
	}
	if o.expectedHead != "" {
		anchor = &storage.AuditAnchor{HeadHash: o.expectedHead, Count: o.expectedCount}
	}
	v, err := store.VerifyAuditFrom(ctx, from, anchor)
	if err != nil {
		return nil, err
	}
	res := &auditVerifyResult{Valid: v.Valid, FirstBadSeq: v.FirstBadSeq, Reason: v.Reason, Truncated: v.Truncated, Count: v.Count, HeadHash: v.HeadHash}
	if v.FirstBadSeq != 0 {
		rows, err := store.ListAudit(ctx, v.FirstBadSeq-2, 2)
		if err != nil {
			return nil, err
		}
		res.Rows = rowsAtBreak(rows, v.FirstBadSeq)
	}
	return res, nil
}

func verifyAuditOnServer(o *auditVerifyOpts) (*auditVerifyResult, error) {
	base := strings.TrimRight(o.pc.server, "/")
	q := url.Values{}
	if o.expectedHead != "" {
		q.Set("expected_head", o.expectedHead)
		q.Set("expected_count", strconv.FormatInt(o.expectedCount, 10))
	}
	if o.fromHash != "" {
		q.Set("from_seq", strconv.FormatInt(o.fromSeq, 10))
		q.Set("from_hash", o.fromHash)
	}
	target := base + "/v1/audit/verify"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	var res auditVerifyResult
	if err := getJSON(&o.pc, target, &res); err != nil {
		return nil, err
	}
	if res.FirstBadSeq != 0 {
		var page struct {
			Items []storage.AuditEvent `json:"items"`
		}
		target := fmt.Sprintf("%s/v1/audit?since=%d&limit=2", base, res.FirstBadSeq-2)
		if err := getJSON(&o.pc, target, &page); err != nil {
			return nil, err
		}
		res.Rows = rowsAtBreak(page.Items, res.FirstBadSeq)
	}
	return &res, nil
}

func getJSON(pc *policyClient, target string, v any) error {
	resp, body, err := pc.do(http.MethodGet, target, nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode %s: %w", target, err)
	}
	return nil
}

// rowsAtBreak keeps the row at bad and the row just before it. The one
// before is missing when it was deleted.
func rowsAtBreak(rows []storage.AuditEvent, bad int64) []storage.AuditEvent {
	var out []storage.AuditEvent
	for _, r := range rows {
		if r.Seq == bad-1 || r.Seq == bad {
			out = append(out, r)
		}
	}
	return out
}

func printJSONTo(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
