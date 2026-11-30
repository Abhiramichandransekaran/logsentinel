package dst

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/bits"

	"mmr"
)

// Fault class 3: equivocation / split view.
//
// A compromised log node keeps two branches that share a prefix and serves
// branch A to auditor 1 and branch B to auditor 2, each with a validly signed
// tree head. The auditors gossip their heads. Using only answers they verify
// against their own signed head (a consistency proof from size k to the head),
// they bisect for the first size where the two histories differ, then ask for
// an inclusion proof of that leaf in each branch. The result is a
// self-contained proof of equivocation that anyone with the log's public key
// can check: two signed heads that commit to two different leaves at the same
// position, O(log N) hashes in total.

// Evidence proves the log signed two incompatible histories.
type Evidence struct {
	A, B         STH
	Index        uint64
	LeafA, LeafB mmr.Hash
	PathA, PathB []mmr.Hash
}

// Hashes is the size of the proof in hashes.
func (e Evidence) Hashes() int { return 2 + len(e.PathA) + len(e.PathB) }

// VerifyEquivocation checks evidence against the log's public key.
func VerifyEquivocation(e Evidence, logPub ed25519.PublicKey) error {
	switch {
	case !e.A.Verify(logPub) || !e.B.Verify(logPub):
		return errors.New("a tree head is not signed by the log")
	case e.Index >= e.A.Size || e.Index >= e.B.Size:
		return errors.New("index outside one of the trees")
	case e.LeafA == e.LeafB:
		return errors.New("the two leaves are the same")
	}
	if err := mmr.VerifyInclusion(e.Index, e.A.Size, e.LeafA, e.PathA, e.A.Root); err != nil {
		return fmt.Errorf("leaf A not under head A: %w", err)
	}
	if err := mmr.VerifyInclusion(e.Index, e.B.Size, e.LeafB, e.PathB, e.B.Root); err != nil {
		return fmt.Errorf("leaf B not under head B: %w", err)
	}
	return nil
}

// view is what one auditor is served by the log.
type view struct {
	tree *mmr.MemTree
	head STH
}

// rootAt is the log answering "root at size k" with a consistency proof to the
// auditor's head; the auditor accepts it only if the proof verifies.
func (v view) rootAt(k uint64) (mmr.Hash, error) {
	root, err := mmr.Root(v.tree, k)
	if err != nil || k == v.head.Size {
		return root, err
	}
	proof, err := mmr.ConsistencyProof(v.tree, k, v.head.Size)
	if err != nil {
		return root, err
	}
	return root, mmr.VerifyConsistency(k, v.head.Size, root, v.head.Root, proof)
}

// FindEquivocation runs the auditors' protocol. It returns nil evidence when
// the two heads are consistent (one history extends the other).
func FindEquivocation(a, b view) (*Evidence, int, error) {
	small := min(a.head.Size, b.head.Size)
	rounds := 1
	ra, err := a.rootAt(small)
	if err != nil {
		return nil, rounds, fmt.Errorf("auditor 1 rejects the log's answer: %w", err)
	}
	rb, err := b.rootAt(small)
	if err != nil {
		return nil, rounds, fmt.Errorf("auditor 2 rejects the log's answer: %w", err)
	}
	if ra == rb {
		return nil, rounds, nil // same prefix: no equivocation
	}
	lo, hi := uint64(0), small // roots agree at lo (empty tree), differ at hi
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		rounds++
		x, err := a.rootAt(mid)
		if err != nil {
			return nil, rounds, err
		}
		y, err := b.rootAt(mid)
		if err != nil {
			return nil, rounds, err
		}
		if x == y {
			lo = mid
		} else {
			hi = mid
		}
	}
	d := hi - 1 // the first leaf the two histories disagree on
	ev := &Evidence{A: a.head, B: b.head, Index: d}
	if ev.LeafA, err = a.tree.Node(mmr.LeafPos(d)); err != nil {
		return nil, rounds, err
	}
	if ev.LeafB, err = b.tree.Node(mmr.LeafPos(d)); err != nil {
		return nil, rounds, err
	}
	if ev.PathA, err = mmr.InclusionProof(a.tree, d, a.head.Size); err != nil {
		return nil, rounds, err
	}
	if ev.PathB, err = mmr.InclusionProof(b.tree, d, b.head.Size); err != nil {
		return nil, rounds, err
	}
	return ev, rounds + 1, nil
}

// EquivResult is one seed's outcome.
type EquivResult struct {
	Seed          uint64
	Attack        bool
	Fork, NA, NB  uint64
	Found         bool
	Hashes, Limit int
	Rounds        int
	Digest        string
	Err           error
}

// RunEquivocation runs fault class 3 for one seed.
func RunEquivocation(seed uint64) (r EquivResult) {
	r.Seed = seed
	s := NewSim(seed, 63)
	rng := s.Rng
	pub, key, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{byte(seed >> 3)}, 64)))
	sign := func(t *mmr.MemTree) STH {
		root, _ := mmr.Root(t, t.Leaves())
		return STH{Size: t.Leaves(), Root: root, Sig: ed25519.Sign(key, sthMessage(t.Leaves(), root))}
	}
	leaf := func(i uint64, branch string) mmr.Hash {
		return mmr.LeafHash(i, []byte(fmt.Sprintf("%s event %d %d", branch, i, seed)))
	}
	r.NA, r.NB = 2+rng.Uint64N(4000), 2+rng.Uint64N(4000)
	r.Attack = rng.IntN(10) < 7
	ta, tb := mmr.NewMemTree(), mmr.NewMemTree()
	r.Fork = min(r.NA, r.NB) // honest: B extends A's history (or the reverse)
	if r.Attack {
		r.Fork = rng.Uint64N(min(r.NA, r.NB)) // first leaf that differs
	}
	for i := uint64(0); i < max(r.NA, r.NB); i++ {
		common := leaf(i, "common")
		if i < r.NA {
			if i < r.Fork {
				ta.AppendLeaf(common)
			} else {
				ta.AppendLeaf(leaf(i, "A"))
			}
		}
		if i < r.NB {
			if i < r.Fork {
				tb.AppendLeaf(common)
			} else if r.Attack {
				tb.AppendLeaf(leaf(i, "B"))
			} else {
				tb.AppendLeaf(leaf(i, "A")) // honest: the same history
			}
		}
	}
	va, vb := view{ta, sign(ta)}, view{tb, sign(tb)}
	s.Tracef("heads %d %x / %d %x", va.head.Size, va.head.Root[:4], vb.head.Size, vb.head.Root[:4])
	ev, rounds, err := FindEquivocation(va, vb)
	r.Rounds = rounds
	if err != nil {
		r.Err = err
		return r
	}
	r.Found = ev != nil
	switch {
	case r.Attack && ev == nil:
		r.Err = fmt.Errorf("split view at leaf %d not detected", r.Fork)
	case !r.Attack && ev != nil:
		r.Err = fmt.Errorf("an honest log was accused")
	case ev != nil:
		r.Hashes = ev.Hashes()
		r.Limit = 2*(bits.Len64(max(r.NA, r.NB))+1) + 2 // two O(log N) paths + two leaves
		if err := VerifyEquivocation(*ev, pub); err != nil {
			r.Err = fmt.Errorf("evidence does not verify: %w", err)
		} else if ev.Index != r.Fork {
			r.Err = fmt.Errorf("evidence at leaf %d, fork at %d", ev.Index, r.Fork)
		} else if r.Hashes > r.Limit {
			r.Err = fmt.Errorf("evidence has %d hashes, more than %d", r.Hashes, r.Limit)
		}
		// Tampered evidence must not verify.
		bad := *ev
		bad.PathA = append([]mmr.Hash(nil), ev.PathA...)
		if len(bad.PathA) > 0 {
			bad.PathA[0][0] ^= 1
			if VerifyEquivocation(bad, pub) == nil {
				r.Err = errors.New("tampered evidence verified")
			}
		}
	}
	s.Tracef("found=%v rounds=%d", r.Found, rounds)
	r.Digest = s.Digest()
	return r
}
