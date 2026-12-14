package storage_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dyokto/omega/internal/server/storage"
)

func TestJoinTokens(t *testing.T) { exerciseJoinTokens(t, newStore(t)) }

func TestPostgresJoinTokens(t *testing.T) { exerciseJoinTokens(t, openPostgresStore(t)) }

// redeemOK records a redemption under kind attest.join_token.
func redeemOK(t storage.JoinToken) (storage.AuditEvent, error) {
	return storage.AuditEvent{Kind: "attest.join_token", Subject: t.SPIFFEID, Decision: "ok"}, nil
}

func exerciseJoinTokens(t *testing.T, s *storage.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	create := func(secret, id string, ttl time.Duration) error {
		_, err := s.CreateJoinToken(ctx, storage.JoinToken{
			ID: storage.JoinTokenID(secret), SPIFFEID: id, CreatedBy: "spiffe://td/admin",
			CreatedAt: now, ExpiresAt: now.Add(ttl),
		}, storage.AuditEvent{Kind: "join_token.create", Subject: id, Decision: "ok"})
		return err
	}

	if err := create("one", "spiffe://td/nodes/n1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := create("one", "spiffe://td/nodes/n1", time.Minute); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := create("bad", "spiffe://td/nodes/n1", 0); err == nil {
		t.Fatal("a token that expires when it is created must be refused")
	}
	got, ev, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("one"), now, redeemOK)
	if err != nil || ev.Seq == 0 || ev.Kind != "attest.join_token" || got.SPIFFEID != "spiffe://td/nodes/n1" || got.CreatedBy != "spiffe://td/admin" || !got.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("consume: %+v %v", got, err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("one"), now, redeemOK); !errors.Is(err, storage.ErrJoinTokenInvalid) {
		t.Fatalf("second use: %v", err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("never"), now, redeemOK); !errors.Is(err, storage.ErrJoinTokenInvalid) {
		t.Fatalf("unknown: %v", err)
	}

	// An expired token is refused, and removed: it stays refused even if
	// the clock is wound back.
	if err := create("old", "spiffe://td/nodes/n2", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("old"), now.Add(time.Minute), redeemOK); !errors.Is(err, storage.ErrJoinTokenInvalid) {
		t.Fatalf("expired: %v", err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("old"), now, redeemOK); !errors.Is(err, storage.ErrJoinTokenInvalid) {
		t.Fatalf("expired token kept: %v", err)
	}

	// A redemption refused by the caller leaves the token unspent, and
	// one whose audit row fails is rolled back too.
	if err := create("kept", "spiffe://td/nodes/n5", time.Minute); err != nil {
		t.Fatal(err)
	}
	refuse := errors.New("refused")
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("kept"), now, func(storage.JoinToken) (storage.AuditEvent, error) {
		return storage.AuditEvent{}, refuse
	}); !errors.Is(err, refuse) {
		t.Fatalf("refused redemption: %v", err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("kept"), now, redeemOK); err != nil {
		t.Fatalf("the refused token must still be redeemable: %v", err)
	}

	// Concurrent redemptions: exactly one wins.
	if err := create("race", "spiffe://td/nodes/n3", time.Minute); err != nil {
		t.Fatal(err)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for range 8 {
		wg.Go(func() {
			if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("race"), now, redeemOK); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent redemptions succeeded, want 1", wins)
	}

	// Only the leader writes.
	s.SetLeaderForTest(true, false)
	if err := create("follower", "spiffe://td/nodes/n4", time.Minute); !errors.Is(err, storage.ErrNotLeader) {
		t.Fatalf("create on a follower: %v", err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("one"), now, redeemOK); !errors.Is(err, storage.ErrNotLeader) {
		t.Fatalf("consume on a follower: %v", err)
	}
	s.SetLeaderForTest(false, false)
}

func TestJoinTokenMAC(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	create := func(secret string) {
		t.Helper()
		if _, err := s.CreateJoinToken(ctx, storage.JoinToken{
			ID: storage.JoinTokenID(secret), SPIFFEID: "spiffe://td/nodes/n1", CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		}, storage.AuditEvent{Kind: "join_token.create", Decision: "ok"}); err != nil {
			t.Fatal(err)
		}
	}

	// A row written without a key does not verify once a keyring is set:
	// it could have been inserted by anyone who can write the database.
	create("unkeyed")
	s.UseAuditKeyring(upstreamCAKeyring(t, "k1", 1))
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("unkeyed"), now, redeemOK); !errors.Is(err, storage.ErrJoinTokenUnverified) {
		t.Fatalf("unkeyed row under a keyring: %v", err)
	}

	create("keyed")
	create("forged")
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("keyed"), now, redeemOK); err != nil {
		t.Fatalf("keyed row: %v", err)
	}
	// The same key id with a different secret stands in for a row MAC'd
	// by someone without the real key.
	s.UseAuditKeyring(upstreamCAKeyring(t, "k1", 2))
	if _, _, err := s.ConsumeJoinToken(ctx, storage.JoinTokenID("forged"), now, redeemOK); !errors.Is(err, storage.ErrJoinTokenUnverified) {
		t.Fatalf("row with a MAC that does not verify: %v", err)
	}
}
