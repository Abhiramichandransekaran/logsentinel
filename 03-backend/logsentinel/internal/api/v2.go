package api

// v2 Module I: Merkle Mountain Range endpoints. Every answer can be checked
// by the caller with the standalone verifiers in package mmr (see
// cmd/mmr-audit); nothing here asks to be trusted.

import (
	"net/http"
	"strconv"

	"logsentinel/internal/store"
	"mmr"
	"sigauth"
)

// V2Head is GET /v2/tree/head.
type V2Head struct {
	Size uint64 `json:"size"`
	Root string `json:"root"`
}

// V2Inclusion is GET /v2/proof/inclusion.
type V2Inclusion struct {
	LeafIndex uint64   `json:"leaf_index"`
	TreeSize  uint64   `json:"tree_size"`
	LeafHash  string   `json:"leaf_hash"`
	Path      []string `json:"path"`
	Root      string   `json:"root"`
}

// V2Consistency is GET /v2/proof/consistency.
type V2Consistency struct {
	First      uint64   `json:"first"`
	Second     uint64   `json:"second"`
	Path       []string `json:"path"`
	FirstRoot  string   `json:"first_root"`
	SecondRoot string   `json:"second_root"`
}

// V2Leaf is GET /v2/leaf: an event's leaf, and whether the event as stored in
// PostgreSQL today still hashes to it.
type V2Leaf struct {
	LeafIndex    uint64 `json:"leaf_index"`
	LeafHash     string `json:"leaf_hash"`
	Canonical    []byte `json:"canonical"` // base64 in JSON; LeafHash = BLAKE3(0x00 || index || canonical)
	EventPresent bool   `json:"event_present"`
	Matches      bool   `json:"matches"`
}

func (s *Server) tree(w http.ResponseWriter) *mmr.DiskTree {
	t := s.Store.MMR()
	if t == nil {
		writeErr(w, http.StatusServiceUnavailable, "mmr_unavailable", "the Merkle Mountain Range is not available")
	}
	return t
}

// queryUint reads a non-negative integer parameter. ok is false when it is
// absent; a malformed value is reported to the client and returns err.
func queryUint(w http.ResponseWriter, r *http.Request, name string) (v uint64, ok bool, err error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return 0, false, nil
	}
	v, err = strconv.ParseUint(raw, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", name+" must be a non-negative integer")
		return 0, false, err
	}
	return v, true, nil
}

func hexAll(hs []mmr.Hash) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.String()
	}
	return out
}

func (s *Server) v2Head(w http.ResponseWriter, _ *http.Request, _ *sigauth.Result) {
	t := s.tree(w)
	if t == nil {
		return
	}
	h := t.Head()
	writeJSON(w, http.StatusOK, V2Head{Size: h.Size, Root: h.Root.String()})
}

func (s *Server) v2Inclusion(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	t := s.tree(w)
	if t == nil {
		return
	}
	size := t.Leaves()
	k, hasK, err := queryUint(w, r, "seq")
	if err != nil {
		return
	}
	n, hasN, err := queryUint(w, r, "tree_size")
	if err != nil {
		return
	}
	if !hasN {
		n = size
	}
	switch {
	case !hasK:
		writeErr(w, http.StatusBadRequest, "bad_request", "seq (leaf index) is required")
		return
	case n == 0 || n > size:
		writeErr(w, http.StatusBadRequest, "bad_request", "tree_size must be between 1 and the current size "+strconv.FormatUint(size, 10))
		return
	case k >= n:
		writeErr(w, http.StatusBadRequest, "bad_request", "seq must be below tree_size")
		return
	}
	path, err := mmr.InclusionProof(t, k, n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	leaf, err := t.Node(mmr.LeafPos(k))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	root, err := mmr.Root(t, n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, V2Inclusion{LeafIndex: k, TreeSize: n, LeafHash: leaf.String(), Path: hexAll(path), Root: root.String()})
}

func (s *Server) v2Consistency(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	t := s.tree(w)
	if t == nil {
		return
	}
	size := t.Leaves()
	m, hasM, err := queryUint(w, r, "first")
	if err != nil {
		return
	}
	n, hasN, err := queryUint(w, r, "second")
	if err != nil {
		return
	}
	if !hasN {
		n = size
	}
	if !hasM || m == 0 || m > n || n > size {
		writeErr(w, http.StatusBadRequest, "bad_request", "need 1 <= first <= second <= current size "+strconv.FormatUint(size, 10))
		return
	}
	path, err := mmr.ConsistencyProof(t, m, n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	rm, err := mmr.Root(t, m)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	rn, err := mmr.Root(t, n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, V2Consistency{First: m, Second: n, Path: hexAll(path), FirstRoot: rm.String(), SecondRoot: rn.String()})
}

func (s *Server) v2Leaf(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	t := s.tree(w)
	if t == nil {
		return
	}
	stream := r.URL.Query().Get("stream_id")
	seq, hasSeq, err := queryUint(w, r, "seq_no")
	if err != nil {
		return
	}
	if stream == "" || !hasSeq || seq == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "stream_id and seq_no (>= 1) are required")
		return
	}
	idx, ok, err := s.Store.LeafFor(r.Context(), stream, int64(seq))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	if !ok || idx >= t.Leaves() {
		writeErr(w, http.StatusNotFound, "not_found", "no Merkle leaf for this event")
		return
	}
	leaf, err := t.Node(mmr.LeafPos(idx))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mmr_error", err.Error())
		return
	}
	out := V2Leaf{LeafIndex: idx, LeafHash: leaf.String()}
	link, err := s.Store.EventLink(r.Context(), stream, int64(seq))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	if link != nil {
		out.EventPresent = true
		out.Canonical = store.CanonicalEvent(link)
		out.Matches = mmr.LeafHash(idx, out.Canonical) == leaf
	}
	writeJSON(w, http.StatusOK, out)
}
