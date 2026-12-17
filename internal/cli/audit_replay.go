package cli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/storage"
)

// auditPage is how many rows one read of the chain asks for; ListAudit
// and GET /v1/audit cap it at 1000.
const auditPage = 1000

type auditReplayOpts struct {
	pc      policyClient
	db      string
	keyFile string
	at      string
}

// auditSource reads the chain and verifies it, through the server or in
// its database.
type auditSource interface {
	list(ctx context.Context, since int64) ([]storage.AuditEvent, error)
	verify(ctx context.Context, anchor storage.AuditAnchor) (*auditVerifyResult, error)
}

type serverAuditSource struct{ o *auditVerifyOpts }

func (s serverAuditSource) list(_ context.Context, since int64) ([]storage.AuditEvent, error) {
	var page struct {
		Items []storage.AuditEvent `json:"items"`
	}
	target := fmt.Sprintf("%s/v1/audit?since=%d&limit=%d", strings.TrimRight(s.o.pc.server, "/"), since, auditPage)
	if err := getJSON(&s.o.pc, target, &page); err != nil {
		return nil, err
	}
	return page.Items, nil
}

func (s serverAuditSource) verify(_ context.Context, anchor storage.AuditAnchor) (*auditVerifyResult, error) {
	s.o.expectedHead, s.o.expectedCount = anchor.HeadHash, anchor.Count
	return verifyAuditOnServer(s.o)
}

type storeAuditSource struct{ store *storage.Store }

func (s storeAuditSource) list(ctx context.Context, since int64) ([]storage.AuditEvent, error) {
	return s.store.ListAudit(ctx, since, auditPage)
}

func (s storeAuditSource) verify(ctx context.Context, anchor storage.AuditAnchor) (*auditVerifyResult, error) {
	v, err := s.store.VerifyAuditFrom(ctx, nil, &anchor)
	if err != nil {
		return nil, err
	}
	return &auditVerifyResult{Valid: v.Valid, FirstBadSeq: v.FirstBadSeq, Reason: v.Reason, Truncated: v.Truncated, Count: v.Count, HeadHash: v.HeadHash}, nil
}

// replayAsOf is the last row a replay applied.
type replayAsOf struct {
	Seq  int64     `json:"seq"`
	Ts   time.Time `json:"ts,omitzero"`
	Hash string    `json:"hash"`
}

func newAuditReplayCommand() *cobra.Command {
	o := &auditReplayOpts{}
	cmd := &cobra.Command{
		Use:   "replay domains|policies",
		Short: "Rebuild domains or stored policies as of a point in the audit chain",
		Long: `Rebuild domains or stored policies as of a point in the audit chain,
from the chain alone, and print them as the list API does, under "items",
with the last row applied under "as_of".

--at is a row's seq (replay through that row) or an RFC 3339 time (replay
the rows up to the first one written after it). Without --at the whole
chain is replayed, which should match the live list.

The rows read are verified first, as omega audit verify does, and the
replay refuses when the chain is broken at or before the last row it
applies. Stored policies come back without their text, which the chain
does not carry; their digests identify it. Policies from --policy-dir are
not in the chain. See docs/audit.md.`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"domains", "policies"},
		RunE: func(c *cobra.Command, args []string) error {
			return runAuditReplay(c, o, args[0])
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.pc.server, "server", "http://127.0.0.1:8080", "control plane HTTP base URL")
	f.StringVar(&o.pc.serverCA, "server-ca", "", "CA bundle (PEM) that verifies the control plane's certificate")
	f.StringVar(&o.pc.cert, "client-cert", "", "client certificate (PEM) with a SPIFFE ID, presented over mTLS; a --require-auth server needs it")
	f.StringVar(&o.pc.key, "client-key", "", "private key (PEM) of --client-cert")
	f.StringVar(&o.db, "db", "", "read the chain directly from this database (a SQLite path or postgres:// DSN), opened read-only, instead of asking --server")
	f.StringVar(&o.keyFile, "audit-hmac-key-file", "", "with --db: the server's audit keyring, needed to verify keyed rows")
	f.StringVar(&o.at, "at", "", "replay through this seq, or up to this RFC 3339 time; default the whole chain")
	return cmd
}

func parseReplayCut(at string) (api.ReplayCut, error) {
	if at == "" {
		return api.ReplayCut{Seq: math.MaxInt64}, nil
	}
	if seq, err := strconv.ParseInt(at, 10, 64); err == nil {
		if seq < 0 {
			return api.ReplayCut{}, errors.New("--at seq must not be negative")
		}
		return api.ReplayCut{Seq: seq}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return api.ReplayCut{}, fmt.Errorf("--at %q is neither a seq nor an RFC 3339 time", at)
	}
	return api.ReplayCut{At: t}, nil
}

func runAuditReplay(c *cobra.Command, o *auditReplayOpts, what string) error {
	if what != "domains" && what != "policies" {
		return fmt.Errorf("replay %q: want domains or policies", what)
	}
	cut, err := parseReplayCut(o.at)
	if err != nil {
		return err
	}
	var src auditSource
	if o.db != "" {
		for _, name := range []string{"server", "server-ca", "client-cert", "client-key"} {
			if c.Flags().Changed(name) {
				return fmt.Errorf("--db and --%s contradict each other: --db reads without the server", name)
			}
		}
		store, err := storage.OpenReadOnly(o.db)
		if err != nil {
			return err
		}
		defer store.Close()
		if o.keyFile != "" {
			kr, err := storage.LoadAuditKeyring(o.keyFile)
			if err != nil {
				return fmt.Errorf("audit-hmac-key-file: %w", err)
			}
			store.UseAuditKeyring(kr)
		}
		src = storeAuditSource{store: store}
	} else {
		if o.keyFile != "" {
			return errors.New("--audit-hmac-key-file needs --db; the server verifies with its own keyring")
		}
		src = serverAuditSource{o: &auditVerifyOpts{pc: o.pc}}
	}

	pre, err := readAuditPrefix(c.Context(), src, cut, map[string]string{"domains": "domain.", "policies": "policy."}[what])
	if err != nil {
		return err
	}
	if cut.At.IsZero() && cut.Seq != math.MaxInt64 && cut.Seq > 0 && pre.head.Seq != cut.Seq {
		return fmt.Errorf("--at %d is not a row of the audit chain", cut.Seq)
	}
	firstBad, err := checkReplayedRows(c.Context(), src, pre, o.db != "" && o.keyFile == "")
	if err != nil {
		return err
	}
	rows := pre.rows

	var items any
	if what == "domains" {
		items, err = api.ReplayDomains(rows)
	} else {
		items, err = api.ReplayPolicies(rows)
	}
	if err != nil {
		return err
	}
	out := struct {
		AsOf        replayAsOf `json:"as_of"`
		FirstBadSeq int64      `json:"first_bad_seq"`
		Items       any        `json:"items"`
	}{AsOf: replayAsOf{Seq: pre.head.Seq, Ts: pre.head.Ts, Hash: pre.prev}, FirstBadSeq: firstBad, Items: items}
	if firstBad != 0 {
		_, _ = fmt.Fprintf(c.ErrOrStderr(), "omega: the audit chain is broken at seq %d, after the rows replayed; run omega audit verify\n", firstBad)
	}
	return printJSONTo(c.OutOrStdout(), out)
}

// auditGenesis is the prev_hash of the first row of the chain.
const auditGenesis = "GENESIS"

// auditPrefix is what a replay read of the chain, up to its cut.
type auditPrefix struct {
	// rows are the rows read whose kind has the replayed prefix.
	rows []storage.AuditEvent
	// head is the last row read, prev its hash (GENESIS before the first
	// row), and count how many rows were read.
	head  storage.AuditEvent
	prev  string
	count int64
	// next is the seq of the first row past the cut, 0 when the chain
	// ends first.
	next int64
	// keyed is true when every row read carries a MAC under a key.
	keyed bool
}

// readAuditPrefix reads the chain from its first row up to the cut,
// checking as it goes that each row chains onto the one before. Only
// the rows whose kind starts with kindPrefix are kept, so the whole
// chain is never held in memory.
func readAuditPrefix(ctx context.Context, src auditSource, cut api.ReplayCut, kindPrefix string) (*auditPrefix, error) {
	p := &auditPrefix{prev: auditGenesis, keyed: true}
	var since int64
	for {
		page, err := src.list(ctx, since)
		if err != nil {
			return nil, err
		}
		for _, ev := range page {
			if !cut.Includes(ev) {
				p.next = ev.Seq
				return p, nil
			}
			if ev.PrevHash != p.prev {
				return nil, fmt.Errorf("audit row %d does not chain onto the row before it; run omega audit verify (see docs/audit.md)", ev.Seq)
			}
			if ev.KeyID == "" || ev.KeyID == "unkeyed" {
				p.keyed = false
			}
			if strings.HasPrefix(ev.Kind, kindPrefix) {
				p.rows = append(p.rows, ev)
			}
			p.head, p.prev = ev, ev.Hash
			p.count++
		}
		if len(page) < auditPage {
			return p, nil
		}
		since = page[len(page)-1].Seq
	}
}

// checkReplayedRows has the rows read verified, anchored on the last of
// them, and returns the seq of a break after them, if any. It refuses a
// break at or before the last row read. It refuses a break after it too,
// unless every row read is keyed: in an unkeyed chain the rows before a
// break can have been rewritten together with their hashes, and the
// break only shows where the rewriting stopped.
func checkReplayedRows(ctx context.Context, src auditSource, p *auditPrefix, noKeyring bool) (int64, error) {
	res, err := src.verify(ctx, storage.AuditAnchor{HeadHash: p.prev, Count: p.count})
	if err != nil {
		return 0, err
	}
	bad := res.FirstBadSeq
	switch {
	case bad != 0 && res.Reason == storage.AuditBreakUnknownKey && noKeyring:
		return bad, fmt.Errorf("audit row %d is keyed: pass the server's --audit-hmac-key-file to verify it", bad)
	case bad != 0 && bad <= p.head.Seq:
		return bad, fmt.Errorf("audit chain is broken at seq %d (%s), within the rows replayed; replay refuses a chain that does not verify (see docs/audit.md)", bad, res.Reason)
	case bad != 0 && !p.keyed:
		return bad, fmt.Errorf("audit chain is broken at seq %d (%s), after the rows replayed, and they are not all keyed, so they can have been rewritten up to the break; replay refuses (see docs/audit.md)", bad, res.Reason)
	case bad == 0 && res.Truncated:
		return 0, errors.New("the rows read are no longer in the audit chain; it changed while being read, or was truncated")
	}
	return bad, nil
}
