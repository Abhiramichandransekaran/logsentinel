package blake3

import (
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
)

func TestKnownDigests(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"},
	} {
		got := Sum256([]byte(c.in))
		if hex.EncodeToString(got[:]) != c.want {
			t.Fatalf("Sum256(%q) = %x, want %s", c.in, got, c.want)
		}
	}
}

type vectorCase struct {
	InputLen int    `json:"input_len"`
	Hash     string `json:"hash"`
}

// vectorInput is the official vectors' input: bytes 0, 1, ..., 250 repeated.
func vectorInput(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func loadVectors(t *testing.T) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/test_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no test vectors loaded")
	}
	return f.Cases
}

// TestOfficialVectors checks every case of the BLAKE3 team's test_vectors.json.
// The default 32-byte output is the prefix of the extended output listed there.
func TestOfficialVectors(t *testing.T) {
	cases := loadVectors(t)
	for _, c := range cases {
		got := Sum256(vectorInput(c.InputLen))
		if want := c.Hash[:64]; hex.EncodeToString(got[:]) != want {
			t.Errorf("input_len %d: got %x, want %s", c.InputLen, got, want)
		}
	}
	t.Logf("%d official vectors checked", len(cases))
}

func TestStreamingMatchesOneShot(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, c := range loadVectors(t) {
		in := vectorInput(c.InputLen)
		want := Sum256(in)
		h := New()
		for rest := in; len(rest) > 0; {
			n := min(len(rest), 1+rng.IntN(2000))
			h.Write(rest[:n])
			rest = rest[n:]
		}
		if got := h.Sum256(); got != want {
			t.Fatalf("input_len %d: streaming %x, one-shot %x", c.InputLen, got, want)
		}
		if again := h.Sum256(); again != want {
			t.Fatalf("input_len %d: second Sum256 changed the result", c.InputLen)
		}
		h.Reset()
		if got := h.Sum256(); got != Sum256(nil) {
			t.Fatalf("input_len %d: after Reset got %x, want the empty hash", c.InputLen, got)
		}
	}
}
