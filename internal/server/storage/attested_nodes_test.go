package storage_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/dyokto/omega/internal/server/storage"
)

func TestClaimAttestedNode(t *testing.T) { exerciseClaimAttestedNode(t, newStore(t)) }

func TestPostgresClaimAttestedNode(t *testing.T) {
	exerciseClaimAttestedNode(t, openPostgresStore(t))
}

func exerciseClaimAttestedNode(t *testing.T, s *storage.Store) {
	t.Helper()
	ctx := context.Background()
	steps := []struct {
		name       string
		kind, node string
		generation int64
		want       bool
	}{
		{"first claim", "aws_iid", "i-1", 100, true},
		{"same generation again", "aws_iid", "i-1", 100, false},
		{"older generation", "aws_iid", "i-1", 50, false},
		{"newer generation", "aws_iid", "i-1", 200, true},
		{"the replaced generation", "aws_iid", "i-1", 100, false},
		{"another node", "aws_iid", "i-2", 100, true},
		{"same node under another kind", "other", "i-1", 100, true},
	}
	for _, st := range steps {
		got, _, err := s.ClaimAttestedNode(ctx, st.kind, st.node, st.generation)
		if err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if got != st.want {
			t.Fatalf("%s: claimed = %v, want %v", st.name, got, st.want)
		}
	}
	if _, _, err := s.ClaimAttestedNode(ctx, "", "i-3", 1); err == nil {
		t.Fatal("empty kind was accepted")
	}
	if _, _, err := s.ClaimAttestedNode(ctx, "aws_iid", "", 1); err == nil {
		t.Fatal("empty node was accepted")
	}

	// Concurrent claims for one document: exactly one wins.
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, err := s.ClaimAttestedNode(ctx, "aws_iid", "i-race", 7)
			if err != nil {
				t.Errorf("concurrent claim: %v", err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("concurrent claims won %d times, want 1", wins)
	}

	// Release puts back the previous generation, or removes a first
	// claim, unless a later claim replaced it.
	claim := func(node string, gen int64) (bool, int64) {
		t.Helper()
		ok, prev, err := s.ClaimAttestedNode(ctx, "rel", node, gen)
		if err != nil {
			t.Fatal(err)
		}
		return ok, prev
	}
	release := func(node string, gen, prev int64) {
		t.Helper()
		if err := s.ReleaseAttestedNode(ctx, "rel", node, gen, prev); err != nil {
			t.Fatal(err)
		}
	}
	if ok, prev := claim("n", 10); !ok || prev != 0 {
		t.Fatalf("first: %v %d", ok, prev)
	}
	release("n", 10, 0)
	if ok, prev := claim("n", 10); !ok || prev != 0 {
		t.Fatalf("after releasing a first claim: %v %d", ok, prev)
	}
	if ok, prev := claim("n", 20); !ok || prev != 10 {
		t.Fatalf("second: %v %d", ok, prev)
	}
	release("n", 20, 10)
	if ok, _ := claim("n", 10); ok {
		t.Fatal("the restored generation was claimable again")
	}
	if ok, prev := claim("n", 20); !ok || prev != 10 {
		t.Fatalf("after release: %v %d", ok, prev)
	}
	if ok, _ := claim("n", 30); !ok {
		t.Fatal("third")
	}
	release("n", 20, 10) // stale: 30 replaced 20
	if ok, _ := claim("n", 25); ok {
		t.Fatal("a stale release moved the generation back")
	}

	// Two first-time claims for one node with different generations
	// race. Whichever order they land in, releasing the later one must
	// not reopen the earlier one if it won.
	for i := range 20 {
		node := fmt.Sprintf("race-%d", i)
		type res struct {
			gen  int64
			ok   bool
			prev int64
		}
		out := make(chan res, 2)
		for _, gen := range []int64{5, 6} {
			go func() {
				ok, prev, err := s.ClaimAttestedNode(ctx, "rel", node, gen)
				if err != nil {
					t.Error(err)
				}
				out <- res{gen, ok, prev}
			}()
		}
		got := map[int64]res{}
		for range 2 {
			r := <-out
			got[r.gen] = r
		}
		if !got[6].ok {
			t.Fatalf("%s: generation 6 lost: %+v", node, got)
		}
		release(node, 6, got[6].prev)
		if ok, _ := claim(node, 5); got[5].ok && ok {
			t.Fatalf("%s: releasing 6 reopened 5, which had won (prev=%d)", node, got[6].prev)
		}
	}

	s.SetLeaderForTest(true, false)
	defer s.SetLeaderForTest(false, false)
	if _, _, err := s.ClaimAttestedNode(ctx, "aws_iid", "i-9", 1); !errors.Is(err, storage.ErrNotLeader) {
		t.Fatalf("follower claim: %v", err)
	}
	if err := s.ReleaseAttestedNode(ctx, "aws_iid", "i-9", 1, 0); !errors.Is(err, storage.ErrNotLeader) {
		t.Fatalf("follower release: %v", err)
	}
}
