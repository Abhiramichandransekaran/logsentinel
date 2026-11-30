package dst

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"time"

	"mmr"
	"sigauth"
)

// Fault class 2: asymmetric network partition.
//
// Six agents (real Module II Ed25519 ratchets, clocks skewed by up to +-45 s)
// send batches through three API nodes (real sigauth verifier: clock window,
// signature, epoch rules; one shared epoch registry and one shared replay
// gate, as PostgreSQL and Valkey are in production) to one log node, which
// sequences, appends to an MMR and answers with a signed tree head. One API
// node is cut off from the log node, in one direction or both, or from its
// clients; clients time out and retry the identical batch through another
// node, sometimes with a mutated body (same Idempotency-Key, or same event
// ids under a new key). Then the partition heals.

// STH is a signed tree head.
type STH struct {
	Size uint64
	Root mmr.Hash
	Sig  []byte
}

func sthMessage(size uint64, root mmr.Hash) []byte {
	b := binary.BigEndian.AppendUint64([]byte("LS2-STH\n"), size)
	return append(b, root[:]...)
}

// Verify checks the head's signature.
func (h STH) Verify(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, sthMessage(h.Size, h.Root), h.Sig)
}

type event struct {
	ID      string         `json:"event_id"`
	Payload map[string]any `json:"payload"`
}

type batchBody struct {
	Stream string  `json:"stream_id"`
	Events []event `json:"events"`
}

type reply struct {
	Status     int
	Code       string
	Accepted   int
	Dups       int
	Head       STH
	ServerTime time.Time
	KnownEpoch uint64
}

type idemEntry struct {
	hash string
	resp reply
}

type stored struct {
	stream, id string
	seq        int64
}

type logNode struct {
	tree  *mmr.MemTree
	key   ed25519.PrivateKey
	seqs  map[string]int64
	ids   map[string]map[string]bool
	idem  map[string]idemEntry
	evs   []stored
	heads []STH
}

func (l *logNode) commit(idem, reqHash string, b batchBody) reply {
	if e, ok := l.idem[idem]; ok {
		if e.hash != reqHash {
			return reply{Status: 422, Code: "idempotency_conflict"}
		}
		return e.resp
	}
	r := reply{Status: 201}
	if l.ids[b.Stream] == nil {
		l.ids[b.Stream] = map[string]bool{}
	}
	for _, ev := range b.Events {
		if l.ids[b.Stream][ev.ID] {
			r.Dups++
			continue
		}
		l.ids[b.Stream][ev.ID] = true
		l.seqs[b.Stream]++
		seq := l.seqs[b.Stream]
		p, _ := json.Marshal(ev.Payload)
		idx := l.tree.Leaves()
		l.tree.AppendLeaf(mmr.LeafHash(idx, []byte(b.Stream+"|"+strconv.FormatInt(seq, 10)+"|"+ev.ID+"|"+string(p))))
		l.evs = append(l.evs, stored{b.Stream, ev.ID, seq})
		r.Accepted++
	}
	if r.Accepted == 0 {
		r.Status = 200
	}
	root, _ := mmr.Root(l.tree, l.tree.Leaves())
	r.Head = STH{Size: l.tree.Leaves(), Root: root, Sig: ed25519.Sign(l.key, sthMessage(l.tree.Leaves(), root))}
	l.heads = append(l.heads, r.Head)
	l.idem[idem] = idemEntry{reqHash, r}
	return r
}

type apiNode struct {
	name string
	ver  *sigauth.EdVerifier
}

type clientState struct {
	id       int
	agent    *sigauth.Agent
	skew     time.Duration // the agent clock's error
	offset   time.Duration // correction learned from server time
	stream   string
	batches  []batchBody
	idems    []string
	cur      int
	attempt  int
	tries    int // sends of the current batch
	answered int // last attempt that got an answer
	node     int
	heads    []STH // heads seen, in the order received
	done     bool
}

// PartitionResult is one seed's outcome.
type PartitionResult struct {
	Seed                                          uint64
	Mode                                          string
	Events, Batches                               int
	Timeouts, Retries, MutatedSame, MutatedNewKey int
	Conflicts, DupsReported, ClockFixes           int
	Rotations                                     uint64
	Dropped                                       int
	Heads                                         int
	ConsistencyChecks                             int
	Digest                                        string
	Codes                                         map[string]int // rejections that caused a retry, by error code
	ForcedRotations                               int
	Err                                           error
}

// RunPartition runs fault class 2 for one seed.
func RunPartition(seed uint64) (r PartitionResult) {
	r.Seed = seed
	s := NewSim(seed, 62)
	rng := s.Rng
	net := NewNet(s)
	ctx := context.Background()

	logPub, logKey, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{byte(seed)}, 64)))
	log := &logNode{tree: mmr.NewMemTree(), key: logKey, seqs: map[string]int64{}, ids: map[string]map[string]bool{}, idem: map[string]idemEntry{}}
	epochs := sigauth.NewMemEpochs()                     // PostgreSQL in production
	gate := sigauth.NewMemReplay(120*time.Second, 1<<20) // Valkey in production

	const nClients = 6
	var agents []sigauth.AgentKey
	clients := make([]*clientState, nClients)
	expected := map[string]bool{}
	for i := range clients {
		seedBytes := make([]byte, 32)
		binary.BigEndian.PutUint64(seedBytes, seed*100+uint64(i))
		id := fmt.Sprintf("agent-%d", i)
		a, _ := sigauth.NewAgent(id, seedBytes)
		c := &clientState{id: i, agent: a, skew: time.Duration(rng.Int64N(int64(90*time.Second))) - 45*time.Second,
			stream: fmt.Sprintf("stream-%d", i%3), node: rng.IntN(3)}
		a.Now = func() time.Time { return s.Now.Add(c.skew + c.offset) }
		agents = append(agents, sigauth.AgentKey{ID: id, Pub: sigauth.PublicKeyForSeed(seedBytes), Scopes: []sigauth.Scope{sigauth.ScopeIngest}})
		for b := 0; b < 12; b++ {
			bb := batchBody{Stream: c.stream}
			for k := 0; k < 1+rng.IntN(15); k++ {
				eid := fmt.Sprintf("c%d-b%d-e%d", i, b, k)
				bb.Events = append(bb.Events, event{ID: eid, Payload: map[string]any{"n": k}})
				expected[c.stream+"/"+eid] = true
			}
			c.batches = append(c.batches, bb)
			c.idems = append(c.idems, fmt.Sprintf("c%d-b%d", i, b))
			r.Batches++
		}
		clients[i] = c
	}
	nodes := make([]*apiNode, 3)
	for i := range nodes {
		v, err := sigauth.NewEdVerifier(ctx, agents, epochs, gate, func() time.Time { return s.Now })
		if err != nil {
			r.Err = err
			return r
		}
		nodes[i] = &apiNode{name: fmt.Sprintf("api%d", i+1), ver: v}
	}

	// The partition: api3 loses the log node (both ways, or only the acks), or its clients.
	modes := []string{"api3<->log cut both ways", "log->api3 cut (commits happen, acks lost)", "api3->clients cut (responses lost)"}
	mode := rng.IntN(len(modes))
	r.Mode = modes[mode]
	start := time.Duration(5+rng.IntN(40)) * time.Second
	heal := start + time.Duration(10+rng.IntN(50))*time.Second
	s.After(start, func() {
		s.Tracef("partition %s", r.Mode)
		switch mode {
		case 0:
			net.Block("api3", "log")
			net.Block("log", "api3")
		case 1:
			net.Block("log", "api3")
		case 2:
			for i := range clients {
				net.Block("api3", fmt.Sprintf("client%d", i))
			}
		}
	})
	s.After(heal, func() { s.Tracef("heal"); net.Heal() })

	var send func(c *clientState)
	send = func(c *clientState) {
		if c.cur >= len(c.batches) {
			c.done = true
			return
		}
		c.attempt++
		c.tries++
		attempt := c.attempt
		b, idem := c.batches[c.cur], c.idems[c.cur]
		if c.tries > 1 && rng.IntN(10) < 3 { // a mutated retry
			mut := batchBody{Stream: b.Stream}
			for _, ev := range b.Events {
				mut.Events = append(mut.Events, event{ID: ev.ID, Payload: map[string]any{"n": ev.Payload["n"], "retry": c.attempt}})
			}
			b = mut
			if rng.IntN(2) == 0 {
				r.MutatedSame++ // same key, different body
			} else {
				r.MutatedNewKey++ // same event ids, new key
				idem = fmt.Sprintf("%s-m%d", idem, c.attempt)
			}
		}
		body, _ := json.Marshal(b)
		req := httptest.NewRequest(http.MethodPost, "/v2/logs/ingest", bytes.NewReader(body))
		req.Header.Set(sigauth.HeaderIdempotency, idem)
		if err := c.agent.Sign(req, body, len(b.Events)); err != nil {
			r.Err = err
			return
		}
		node := nodes[c.node]
		from := fmt.Sprintf("client%d", c.id)
		s.Tracef("%s send batch %d attempt %d via %s", from, c.cur, attempt, node.name)
		respond := func(rp reply) {
			net.Send(node.name, from, func() {
				if attempt != c.attempt || c.done {
					return // a late answer to an attempt already retried
				}
				c.answered = attempt
				c.agent.Acknowledge(rp.KnownEpoch)
				switch {
				case rp.Status == 201 || rp.Status == 200:
					if !rp.Head.Verify(logPub) {
						r.Err = fmt.Errorf("unsigned tree head")
					}
					c.heads = append(c.heads, rp.Head)
					r.DupsReported += rp.Dups
					c.cur++
					c.tries = 0
					// think time: runs last minutes, so keys rotate (60 s) mid-partition
					s.After(time.Duration(1000+rng.IntN(9000))*time.Millisecond, func() { send(c) })
				case rp.Code == sigauth.CodeStaleTimestamp:
					r.ClockFixes++ // learn the server's time, retry at once
					c.offset = rp.ServerTime.Sub(s.Now.Add(c.skew))
					send(c)
				case rp.Code == sigauth.CodeEpochExpired || rp.Code == sigauth.CodeEpochExhausted:
					r.ForcedRotations++ // the server says this key is used up: rotate now
					if err := c.agent.Rotate(); err != nil {
						r.Err = err
					}
					send(c)
				case rp.Code == "idempotency_conflict":
					r.Conflicts++ // the key already holds the original: resend the original
					send(c)
				default:
					r.Retries++
					if r.Codes == nil {
						r.Codes = map[string]int{}
					}
					r.Codes[rp.Code]++
					c.node = (c.node + 1) % 3
					s.After(50*time.Millisecond, func() { send(c) })
				}
			})
		}
		net.Send(from, node.name, func() {
			res, known, err := node.ver.Authenticate(ctx, req, body, len(b.Events))
			if err != nil {
				ae, _ := sigauth.AsError(err)
				code := "error"
				if ae != nil {
					code = ae.Code
				}
				respond(reply{Status: 401, Code: code, ServerTime: s.Now, KnownEpoch: known})
				return
			}
			_ = res
			sum := fmt.Sprintf("%x", body)
			net.Send(node.name, "log", func() {
				rp := log.commit(idem, sum, b)
				rp.ServerTime, rp.KnownEpoch = s.Now, known
				s.Tracef("log commit %s status %d size %d", idem, rp.Status, rp.Head.Size)
				net.Send("log", node.name, func() { respond(rp) })
			})
		})
		// Timeout: retry the same batch through the next node.
		s.After(400*time.Millisecond, func() {
			if attempt == c.attempt && c.answered != attempt && !c.done {
				r.Timeouts++
				r.Retries++
				c.node = (c.node + 1) % 3
				send(c)
			}
		})
	}
	for _, c := range clients {
		c := c
		s.After(time.Duration(rng.IntN(500))*time.Millisecond, func() { send(c) })
	}
	s.Run(s.Now.Add(30 * time.Minute))
	if r.Err != nil {
		return r
	}

	// ---- invariants ---------------------------------------------------------
	for _, c := range clients {
		if !c.done {
			r.Err = fmt.Errorf("client %d stuck at batch %d (liveness after heal)", c.id, c.cur)
			return r
		}
		r.Rotations += c.agent.Epoch()
		for i := 1; i < len(c.heads); i++ { // real-time order: a later ack never shows an older log
			if c.heads[i].Size < c.heads[i-1].Size {
				r.Err = fmt.Errorf("client %d saw head %d after %d", c.id, c.heads[i].Size, c.heads[i-1].Size)
				return r
			}
		}
	}
	seen := map[string]bool{}
	bySeq := map[string][]int64{}
	for _, e := range log.evs {
		k := e.stream + "/" + e.id
		if seen[k] {
			r.Err = fmt.Errorf("event %s stored twice", k)
			return r
		}
		seen[k] = true
		bySeq[e.stream] = append(bySeq[e.stream], e.seq)
	}
	if len(seen) != len(expected) {
		r.Err = fmt.Errorf("%d distinct events stored, %d sent", len(seen), len(expected))
		return r
	}
	for stream, seqs := range bySeq {
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		for i, q := range seqs {
			if q != int64(i+1) {
				r.Err = fmt.Errorf("%s: sequence numbers %v: duplicate or gap at %d", stream, seqs[:min(len(seqs), 20)], i)
				return r
			}
		}
	}
	// Linearizable roots: every head any client saw is a prefix of the one
	// history; consistency proofs hold between all of them, across the heal.
	all := map[uint64]STH{}
	for _, c := range clients {
		for _, h := range c.heads {
			if prev, ok := all[h.Size]; ok && prev.Root != h.Root {
				r.Err = fmt.Errorf("two different roots for size %d", h.Size)
				return r
			}
			all[h.Size] = h
			r.Heads++
		}
	}
	sizes := make([]uint64, 0, len(all))
	for n := range all {
		sizes = append(sizes, n)
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	final, _ := mmr.Root(log.tree, log.tree.Leaves())
	for i, m := range sizes {
		next, nextRoot := log.tree.Leaves(), final
		if i+1 < len(sizes) {
			next, nextRoot = sizes[i+1], all[sizes[i+1]].Root
		}
		if m == next {
			continue
		}
		proof, err := mmr.ConsistencyProof(log.tree, m, next)
		if err == nil {
			err = mmr.VerifyConsistency(m, next, all[m].Root, nextRoot, proof)
		}
		if err != nil {
			r.Err = fmt.Errorf("consistency %d -> %d: %v", m, next, err)
			return r
		}
		r.ConsistencyChecks++
	}
	r.Events = len(log.evs)
	r.Dropped = net.Dropped
	s.Tracef("final size %d", log.tree.Leaves())
	r.Digest = s.Digest()
	return r
}
