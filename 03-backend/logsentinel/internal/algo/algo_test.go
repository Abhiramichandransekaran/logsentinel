package algo

import (
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

func TestLC239SlidingWindowMaximum(t *testing.T) {
	cases := []struct {
		nums []int
		k    int
		want []int
	}{
		{[]int{1, 3, -1, -3, 5, 3, 6, 7}, 3, []int{3, 3, 5, 5, 6, 7}}, // LeetCode example 1
		{[]int{1}, 1, []int{1}}, // example 2
		{[]int{9, 8, 7, 6}, 2, []int{9, 8, 7}},
		{[]int{4, 4, 4}, 2, []int{4, 4}},
	}
	for _, c := range cases {
		if got := maxSlidingWindow(c.nums, c.k); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v k=%d: got %v want %v", c.nums, c.k, got, c.want)
		}
	}
}

func TestSlidingMaxMatchesBruteForce(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for trial := 0; trial < 200; trial++ {
		n := 1 + r.Intn(60)
		k := 1 + r.Intn(n)
		nums := make([]int, n)
		for i := range nums {
			nums[i] = r.Intn(20) - 5
		}
		got := TrailingMax(nums, k)
		for i := range nums {
			m := nums[i]
			for j := max(0, i-k+1); j <= i; j++ {
				m = max(m, nums[j])
			}
			if got[i] != m {
				t.Fatalf("trailing max mismatch at %d", i)
			}
		}
	}
}

func TestLC23MergeKSortedLists(t *testing.T) {
	mk := func(v ...int) *ListNode {
		d := &ListNode{}
		c := d
		for _, x := range v {
			c.Next = &ListNode{Val: x}
			c = c.Next
		}
		return d.Next
	}
	got := []int{}
	for n := mergeKLists([]*ListNode{mk(1, 4, 5), mk(1, 3, 4), mk(2, 6)}); n != nil; n = n.Next {
		got = append(got, n.Val)
	}
	if !reflect.DeepEqual(got, []int{1, 1, 2, 3, 4, 4, 5, 6}) {
		t.Fatalf("got %v", got)
	}
	if mergeKLists(nil) != nil || mergeKLists([]*ListNode{nil}) != nil {
		t.Fatal("empty cases")
	}
}

func TestMergeKGenericIsSortedAndStable(t *testing.T) {
	type ev struct {
		ts     int
		stream string
	}
	lists := [][]ev{
		{{1, "auth"}, {5, "auth"}, {9, "auth"}},
		{{1, "iam"}, {2, "iam"}},
		{},
		{{0, "data"}, {5, "data"}},
	}
	got := MergeK(lists, func(a, b ev) bool { return a.ts < b.ts })
	want := []ev{{0, "data"}, {1, "auth"}, {1, "iam"}, {2, "iam"}, {5, "auth"}, {5, "data"}, {9, "auth"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestLC56MergeIntervals(t *testing.T) {
	if got := merge([][]int{{1, 3}, {2, 6}, {8, 10}, {15, 18}}); !reflect.DeepEqual(got, [][]int{{1, 6}, {8, 10}, {15, 18}}) {
		t.Fatalf("got %v", got)
	}
	if got := merge([][]int{{1, 4}, {4, 5}}); !reflect.DeepEqual(got, [][]int{{1, 5}}) {
		t.Fatalf("got %v", got)
	}
}

func TestIntersectionsMatchesBruteForce(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	gen := func(n int) []Interval {
		out := make([]Interval, n)
		for i := range out {
			s := int64(r.Intn(100))
			out[i] = Interval{Start: s, End: s + int64(r.Intn(15))}
		}
		return out
	}
	for trial := 0; trial < 100; trial++ {
		a, b := gen(r.Intn(10)), gen(r.Intn(10))
		var want []Pair
		for i := range a {
			for j := range b {
				if a[i].Overlaps(b[j]) {
					want = append(want, Pair{A: i, B: j, Overlap: Interval{Start: max(a[i].Start, b[j].Start), End: min(a[i].End, b[j].End)}})
				}
			}
		}
		got := Intersections(a, b)
		sort.Slice(want, func(i, j int) bool {
			if want[i].A != want[j].A {
				return want[i].A < want[j].A
			}
			return want[i].B < want[j].B
		})
		if len(got) != len(want) || (len(got) > 0 && !reflect.DeepEqual(got, want)) {
			t.Fatalf("trial %d: got %v want %v", trial, got, want)
		}
	}
}

func TestFindBursts(t *testing.T) {
	// failed logins (seconds): a burst of 6 within 60s, then quiet, then 2.
	ts := []int64{0, 100, 200, 205, 210, 220, 230, 240, 900, 950}
	bs := FindBursts(ts, 60, 5)
	if len(bs) != 1 || bs[0].Start != 200 || bs[0].End != 240 || bs[0].Peak != 6 {
		t.Fatalf("got %+v", bs)
	}
}

func TestDistinctBurst(t *testing.T) {
	ts := []int64{0, 10, 20, 30, 1000}
	ips := []string{"1.1.1.1", "1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}
	bs := DistinctBurst(ts, ips, 60, 3)
	if len(bs) != 1 || bs[0].Peak != 3 || bs[0].StartIdx != 0 || bs[0].EndIdx != 3 {
		t.Fatalf("got %+v", bs)
	}
}
