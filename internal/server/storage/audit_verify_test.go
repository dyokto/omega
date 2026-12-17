package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Each way of breaking the chain is reported at the right row with its
// reason, and the rows after the break verify from a checkpoint.
func TestVerifyAuditReasonAndResume(t *testing.T) {
	cases := []struct {
		name    string
		keyed   bool
		tamper  string
		wantBad int64
		reason  string
	}{
		{"edited row", false, `UPDATE audit_log SET subject = 'x' WHERE seq = 3`, 3, AuditBreakHash},
		{"edited keyed row", true, `UPDATE audit_log SET subject = 'x' WHERE seq = 3`, 3, AuditBreakHash},
		{"deleted row", false, `DELETE FROM audit_log WHERE seq = 3`, 4, AuditBreakPrevHash},
		{"relinked row", false, `UPDATE audit_log SET prev_hash = 'x' WHERE seq = 3`, 3, AuditBreakPrevHash},
		{"unknown key", true, `UPDATE audit_log SET key_id = 'gone' WHERE seq = 3`, 3, AuditBreakUnknownKey},
		{"downgrade", true, `UPDATE audit_log SET key_id = 'unkeyed' WHERE seq = 3`, 3, AuditBreakDowngrade},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := openAuditTestStore(t)
			if tc.keyed {
				store.UseAuditKeyring(mustKeyring(t, "k1", map[string][]byte{"k1": key(1)}))
			}
			for i := 0; i < 6; i++ {
				if _, err := store.AppendAudit(ctx, AuditEvent{Kind: "k", Subject: "s"}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.db.ExecContext(ctx, tc.tamper); err != nil {
				t.Fatal(err)
			}
			res, err := store.VerifyAudit(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Valid || res.FirstBadSeq != tc.wantBad || res.Reason != tc.reason {
				t.Fatalf("got %+v, want first_bad=%d reason=%s", res, tc.wantBad, tc.reason)
			}

			// Resume after the reported row, from the hash stored for it.
			var hash string
			if err := store.db.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = ?`, res.FirstBadSeq).Scan(&hash); err != nil {
				t.Fatal(err)
			}
			from := &AuditCheckpoint{Seq: res.FirstBadSeq, Hash: hash}
			if _, err := store.AppendAudit(ctx, AuditEvent{Kind: "after"}); err != nil {
				t.Fatal(err)
			}
			res, err = store.VerifyAuditFrom(ctx, from, nil)
			if err != nil || !res.Valid || res.Count != 7-tc.wantBad {
				t.Fatalf("resumed walk: %+v err=%v, want valid with %d rows", res, err, 7-tc.wantBad)
			}
			// An anchor taken from that walk pins the resumed segment.
			anchor := &AuditAnchor{HeadHash: res.HeadHash, Count: res.Count}
			if _, err := store.db.ExecContext(ctx, `DELETE FROM audit_log WHERE seq = 7`); err != nil {
				t.Fatal(err)
			}
			res, err = store.VerifyAuditFrom(ctx, from, anchor)
			if err != nil || res.Valid || !res.Truncated {
				t.Fatalf("truncated resumed segment: %+v err=%v", res, err)
			}
			// A later edit is still caught after the checkpoint.
			if _, err := store.db.ExecContext(ctx, `UPDATE audit_log SET subject = 'y' WHERE seq = 6`); err != nil {
				t.Fatal(err)
			}
			res, err = store.VerifyAuditFrom(ctx, from, nil)
			if err != nil || res.FirstBadSeq != 6 || res.Reason != AuditBreakHash {
				t.Fatalf("edit after checkpoint: %+v err=%v", res, err)
			}
		})
	}
}

func TestVerifyAuditFromChecksTheCheckpoint(t *testing.T) {
	ctx := context.Background()
	store := openAuditTestStore(t)
	for i := 0; i < 3; i++ {
		if _, err := store.AppendAudit(ctx, AuditEvent{Kind: "k"}); err != nil {
			t.Fatal(err)
		}
	}
	var h1, h3 string
	_ = store.db.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = 1`).Scan(&h1)
	_ = store.db.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = 3`).Scan(&h3)
	// A checkpoint the database does not hold never reads as verified,
	// including one at or past the head, where no row would be walked.
	for _, from := range []AuditCheckpoint{
		{Seq: 1, Hash: "not-the-hash"},
		{Seq: 9, Hash: h3},
		{Seq: 2, Hash: h1},
	} {
		res, err := store.VerifyAuditFrom(ctx, &from, nil)
		if err != nil || res.Valid || res.FirstBadSeq != from.Seq || res.Reason != AuditBreakCheckpoint {
			t.Errorf("checkpoint %+v: %+v err=%v", from, res, err)
		}
	}
	// The head itself is a valid checkpoint with nothing after it yet.
	if res, err := store.VerifyAuditFrom(ctx, &AuditCheckpoint{Seq: 3, Hash: h3}, nil); err != nil || !res.Valid || res.Count != 0 {
		t.Errorf("checkpoint at the head: %+v err=%v", res, err)
	}
	if _, err := store.db.ExecContext(ctx, `DELETE FROM audit_log WHERE seq = 3`); err != nil {
		t.Fatal(err)
	}
	if res, err := store.VerifyAuditFrom(ctx, &AuditCheckpoint{Seq: 3, Hash: h3}, nil); err != nil || res.Reason != AuditBreakCheckpoint {
		t.Errorf("deleted checkpoint row: %+v err=%v", res, err)
	}
	for _, from := range []*AuditCheckpoint{{Seq: 0, Hash: "h"}, {Seq: 1}} {
		if _, err := store.VerifyAuditFrom(ctx, from, nil); err == nil {
			t.Errorf("checkpoint %+v accepted", from)
		}
	}
}

func TestOpenReadOnly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := OpenReadOnly(filepath.Join(dir, "missing.db")); err == nil {
		t.Fatal("a missing SQLite file must not be created")
	}
	for _, spec := range []string{"file:" + filepath.Join(dir, "x.db"), filepath.Join(dir, "x.db?mode=rw"), filepath.Join(dir, "x#.db")} {
		if _, err := OpenReadOnly(spec); err == nil {
			t.Errorf("%s: accepted", spec)
		}
	}
	path := filepath.Join(dir, "omega.db")
	rw, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.AppendAudit(ctx, AuditEvent{Kind: "k"}); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if res, err := ro.VerifyAudit(ctx, nil); err != nil || !res.Valid || res.Count != 1 {
		t.Fatalf("verify read-only: %+v err=%v", res, err)
	}
	if _, err := ro.db.ExecContext(ctx, `DELETE FROM audit_log`); err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("write through a read-only store: %v", err)
	}
	_ = rw.Close()
}

// A walk that starts after the last keyed row, by a verifier without the
// keyring, still rejects an unkeyed row forged onto the keyed chain.
func TestVerifyAuditFromCatchesDowngradeWithoutKeyring(t *testing.T) {
	ctx := context.Background()
	store := openAuditTestStore(t)
	store.UseAuditKeyring(mustKeyring(t, "k1", map[string][]byte{"k1": key(1)}))
	var head AuditEvent
	for i := 0; i < 3; i++ {
		ev, err := store.AppendAudit(ctx, AuditEvent{Kind: "k"})
		if err != nil {
			t.Fatal(err)
		}
		head = ev
	}
	for _, dropEpoch := range []bool{false, true} {
		// The forger writes without the key, and the walk runs without a
		// keyring; then again with the epoch row deleted, where the keyed
		// checkpoint row is what still marks the chain as keyed.
		store.UseAuditKeyring(nil)
		store.keyedEpochRecorded = false
		ev, err := store.AppendAudit(ctx, AuditEvent{Kind: "forged"})
		if err != nil {
			t.Fatal(err)
		}
		if dropEpoch {
			if _, err := store.db.ExecContext(ctx, `DELETE FROM audit_meta`); err != nil {
				t.Fatal(err)
			}
		}
		res, err := store.VerifyAuditFrom(ctx, &AuditCheckpoint{Seq: head.Seq, Hash: head.Hash}, nil)
		if err != nil || res.Valid || res.FirstBadSeq != head.Seq+1 || res.Reason != AuditBreakDowngrade {
			t.Fatalf("dropEpoch=%v forged seq %d: %+v err=%v", dropEpoch, ev.Seq, res, err)
		}
	}
}
