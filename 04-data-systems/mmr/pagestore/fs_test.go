package pagestore

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
)

func mustOpen(t *testing.T, fs FS, name string) File {
	t.Helper()
	f, err := fs.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func readAll(t *testing.T, f File) []byte {
	t.Helper()
	n, err := f.Size()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, n)
	if n > 0 {
		if _, err := f.ReadAt(b, 0); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func TestMemFSSyncedWritesSurviveCrash(t *testing.T) {
	fs := NewMemFS()
	f := mustOpen(t, fs, "a")
	f.WriteAt(bytes.Repeat([]byte{7}, 1024), 0)
	f.Sync()
	fs.Crash(rand.New(rand.NewPCG(1, 1)))
	if got := readAll(t, mustOpen(t, fs, "a")); !bytes.Equal(got, bytes.Repeat([]byte{7}, 1024)) {
		t.Fatal("synced data changed by a crash")
	}
}

func TestMemFSUnsyncedWritesTornBySector(t *testing.T) {
	outcomes := map[string]int{}
	for seed := uint64(1); seed <= 200; seed++ {
		fs := NewMemFS()
		f := mustOpen(t, fs, "a")
		f.WriteAt(make([]byte, 8*512), 0) // old content: zeros, durable
		f.Sync()
		f.WriteAt(bytes.Repeat([]byte{0xAB}, 8*512), 0) // new content, not synced
		fs.Crash(rand.New(rand.NewPCG(seed, 2)))
		got := readAll(t, mustOpen(t, fs, "a"))
		kept := 0
		for s := 0; s < 8; s++ {
			sec := got[s*512 : (s+1)*512]
			switch {
			case bytes.Equal(sec, make([]byte, 512)):
			case bytes.Equal(sec, bytes.Repeat([]byte{0xAB}, 512)):
				kept++
			default:
				t.Fatalf("seed %d: sector %d is neither all-old nor all-new", seed, s)
			}
		}
		switch kept {
		case 0:
			outcomes["none"]++
		case 8:
			outcomes["all"]++
		default:
			outcomes["torn"]++
		}
	}
	if outcomes["none"] == 0 || outcomes["all"] == 0 || outcomes["torn"] == 0 {
		t.Fatalf("crash outcomes not all exercised: %v", outcomes)
	}
	t.Logf("outcomes over 200 seeds: %v", outcomes)
}

func TestMemFSCrashAfter(t *testing.T) {
	fs := NewMemFS()
	f := mustOpen(t, fs, "a")
	fs.CrashAfter(2)
	if _, err := f.WriteAt([]byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{2}, 0); !errors.Is(err, ErrCrashed) {
		t.Fatalf("third mutating call: err = %v, want ErrCrashed", err)
	}
	if _, err := f.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrCrashed) {
		t.Fatalf("read after crash: err = %v, want ErrCrashed", err)
	}
	fs.Crash(rand.New(rand.NewPCG(3, 3)))
	if got := readAll(t, mustOpen(t, fs, "a")); !bytes.Equal(got, []byte{1}) {
		t.Fatalf("after crash: %v, want the synced [1]", got)
	}
}

func TestMemFSFlipBit(t *testing.T) {
	fs := NewMemFS()
	f := mustOpen(t, fs, "a")
	f.WriteAt([]byte{0, 0}, 0)
	f.Sync()
	fs.FlipBit("a", 1, 3)
	fs.Crash(rand.New(rand.NewPCG(4, 4))) // the flip is durable
	if got := readAll(t, mustOpen(t, fs, "a")); !bytes.Equal(got, []byte{0, 8}) {
		t.Fatalf("got %v, want [0 8]", got)
	}
}

func TestOSFSRoundTrip(t *testing.T) {
	dir := t.TempDir()
	fs, err := NewOSFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := mustOpen(t, fs, "data.seg")
	t.Logf("direct I/O active: %v", fs.DirectIO())
	buf := AlignedBuffer(2 * PageSize)
	for i := range buf {
		buf[i] = byte(i * 7)
	}
	if _, err := f.WriteAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	fs2, _ := NewOSFS(dir)
	g := mustOpen(t, fs2, "data.seg")
	defer g.Close()
	if n, _ := g.Size(); n != 2*PageSize {
		t.Fatalf("size %d, want %d", n, 2*PageSize)
	}
	back := AlignedBuffer(2 * PageSize)
	if _, err := g.ReadAt(back, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, buf) {
		t.Fatal("data read back differs")
	}
	if ok, _ := fs2.Exists("data.seg"); !ok {
		t.Fatal("Exists = false")
	}
	g.Close()
	if err := fs2.Remove("data.seg"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := fs2.Exists("data.seg"); ok {
		t.Fatal("file still exists after Remove")
	}
}
