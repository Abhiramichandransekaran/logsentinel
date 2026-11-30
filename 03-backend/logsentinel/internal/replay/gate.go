package replay

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed replay.lua
var script string

var scriptSHA = func() string { s := sha1.Sum([]byte(script)); return hex.EncodeToString(s[:]) }()

// Spec values: a strict 120-second validity window. Buckets are 10 s, so the
// 12 previous buckets plus the current one cover at least 120 s.
const (
	BucketSpan = 10 * time.Second
	Buckets    = 13
	Window     = 120 * time.Second
)

// Gate implements sigauth.ReplayGate on Valkey.
type Gate struct {
	Prefix     string // key namespace, default "rg"
	Partitions int    // default 16
	NB         int    // cuckoo buckets per filter (power of two), default 4096 => 16,384 ids per partition per 10 s
	MaxKicks   int    // default 500
	BloomBits  int    // power of two, default 1<<17

	p *pool

	Admitted, Replays, BloomInserts atomic.Int64
}

// NewGate connects to addr ("host:port") and loads the script.
func NewGate(ctx context.Context, addr string) (*Gate, error) {
	g := &Gate{Prefix: "rg", Partitions: 16, NB: 4096, MaxKicks: 500, BloomBits: 1 << 17, p: newPool(addr, 32)}
	if _, err := g.p.do(ctx, []byte("SCRIPT"), []byte("LOAD"), []byte(script)); err != nil {
		g.p.close()
		return nil, fmt.Errorf("replay gate %s: %w", addr, err)
	}
	return g, nil
}

// Close releases connections.
func (g *Gate) Close() { g.p.close() }

// Ping checks that Valkey answers.
func (g *Gate) Ping(ctx context.Context) error {
	_, err := g.p.do(ctx, []byte("PING"))
	return err
}

// Admit reports whether id was not seen in the last 120 s, and records it. It
// is atomic across every API node sharing the Valkey instance.
func (g *Gate) Admit(ctx context.Context, id string, now time.Time) (bool, error) {
	sum := sha256.Sum256([]byte(id))
	fp := sum[0:4]
	if binary.BigEndian.Uint32(fp) == 0 {
		fp = []byte{0, 0, 0, 1} // all-zero marks an empty slot
	}
	i1 := binary.BigEndian.Uint32(sum[4:8]) & uint32(g.NB-1)
	part := int(binary.BigEndian.Uint32(sum[8:12]) % uint32(g.Partitions))
	b := now.UnixMilli() / BucketSpan.Milliseconds()

	args := make([][]byte, 0, 3+2*Buckets+6)
	args = append(args, []byte("EVALSHA"), []byte(scriptSHA), []byte(strconv.Itoa(2*Buckets)))
	for k := Buckets - 1; k >= 0; k-- { // oldest first, current last
		args = append(args, []byte(g.key(part, b-int64(k), "")))
	}
	for k := Buckets - 1; k >= 0; k-- {
		args = append(args, []byte(g.key(part, b-int64(k), ":bloom")))
	}
	ttl := (Window + 3*BucketSpan).Milliseconds()
	args = append(args, fp, []byte(strconv.FormatUint(uint64(i1), 10)), []byte(strconv.Itoa(g.NB)),
		[]byte(strconv.Itoa(g.MaxKicks)), []byte(strconv.FormatInt(ttl, 10)), []byte(strconv.Itoa(g.BloomBits)))

	v, err := g.p.do(ctx, args...)
	var se ServerError
	if errors.As(err, &se) && strings.HasPrefix(string(se), "NOSCRIPT") { // Valkey restarted: reload
		if _, err = g.p.do(ctx, []byte("SCRIPT"), []byte("LOAD"), []byte(script)); err == nil {
			v, err = g.p.do(ctx, args...)
		}
	}
	if err != nil {
		return false, err
	}
	n, ok := v.(int64)
	if !ok {
		return false, fmt.Errorf("replay gate: unexpected reply %v", v)
	}
	switch n {
	case 0:
		g.Replays.Add(1)
		return false, nil
	case 2:
		g.BloomInserts.Add(1)
	}
	g.Admitted.Add(1)
	return true, nil
}

// key: the {partition} hash tag keeps one partition's buckets on one shard.
func (g *Gate) key(part int, bucket int64, suffix string) string {
	return g.Prefix + ":{" + strconv.Itoa(part) + "}:" + strconv.FormatInt(bucket, 10) + suffix
}

// Stats for /v1/stats.
func (g *Gate) Stats() map[string]any {
	return map[string]any{"backend": "valkey", "admitted": g.Admitted.Load(), "replays_blocked": g.Replays.Load(),
		"bloom_overflow_inserts": g.BloomInserts.Load(), "partitions": g.Partitions, "bucket_seconds": int(BucketSpan.Seconds()),
		"window_seconds": int(Window.Seconds())}
}
