package pagestore

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"unsafe"
)

func encodeRandom(rng *rand.Rand) ([]byte, PageHeader, []byte) {
	h := PageHeader{Kind: KindNode, Count: uint16(rng.IntN(128)), Epoch: rng.Uint32(), Start: rng.Uint64()}
	payload := make([]byte, rng.IntN(PayloadSize+1))
	for i := range payload {
		payload[i] = byte(rng.Uint32())
	}
	page := make([]byte, PageSize)
	EncodePage(page, h, payload)
	return page, h, payload
}

func TestPageRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 1))
	for i := 0; i < 200; i++ {
		page, h, payload := encodeRandom(rng)
		gh, gp, err := DecodePage(page)
		if err != nil {
			t.Fatal(err)
		}
		if gh != h {
			t.Fatalf("header %+v, want %+v", gh, h)
		}
		if len(gp) != PayloadSize || !bytes.Equal(gp[:len(payload)], payload) {
			t.Fatal("payload changed")
		}
		if !bytes.Equal(gp[len(payload):], make([]byte, PayloadSize-len(payload))) {
			t.Fatal("unused payload bytes are not zero")
		}
	}
}

func TestPageEveryBitFlipDetected(t *testing.T) {
	page, _, _ := encodeRandom(rand.New(rand.NewPCG(2, 2)))
	for bit := 0; bit < PageSize*8; bit++ {
		p := append([]byte(nil), page...)
		p[bit/8] ^= 1 << (bit % 8)
		if _, _, err := DecodePage(p); !errors.Is(err, ErrPageCorrupt) {
			t.Fatalf("bit %d flipped: err = %v, want ErrPageCorrupt", bit, err)
		}
	}
}

func TestPageRejectsBadMagicVersionKind(t *testing.T) {
	page := make([]byte, PageSize)
	EncodePage(page, PageHeader{Kind: 9, Count: 1}, []byte{1})
	if _, _, err := DecodePage(page); !errors.Is(err, ErrPageCorrupt) {
		t.Fatalf("unknown kind: err = %v", err)
	}
	if _, _, err := DecodePage(make([]byte, PageSize)); !errors.Is(err, ErrPageCorrupt) {
		t.Fatalf("all-zero page: err = %v", err)
	}
	if _, _, err := DecodePage(make([]byte, 100)); !errors.Is(err, ErrPageCorrupt) {
		t.Fatalf("short page: err = %v", err)
	}
}

func TestAlignedBuffer(t *testing.T) {
	for _, n := range []int{4096, 8192, 65536} {
		b := AlignedBuffer(n)
		if len(b) != n || uintptr(unsafe.Pointer(&b[0]))%PageSize != 0 {
			t.Fatalf("AlignedBuffer(%d): len %d, address %% 4096 = %d", n, len(b), uintptr(unsafe.Pointer(&b[0]))%PageSize)
		}
	}
}
