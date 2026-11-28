package algo

// MaxSlidingWindow returns, for every window of k consecutive values, its
// maximum. A deque holds indices whose values are strictly decreasing; each
// index is pushed and popped at most once, so the total cost is O(n).
//
// LogSentinel uses it to compute the rolling peak of failed logins per time
// bucket without re-scanning the window on every step.
func MaxSlidingWindow(nums []int, k int) []int {
	if k <= 0 || len(nums) == 0 {
		return nil
	}
	if k > len(nums) {
		k = len(nums)
	}
	out := make([]int, 0, len(nums)-k+1)
	dq := make([]int, 0, k) // indices, values decreasing front->back
	for i, x := range nums {
		if len(dq) > 0 && dq[0] <= i-k { // front fell out of the window
			dq = dq[1:]
		}
		for len(dq) > 0 && nums[dq[len(dq)-1]] <= x { // dominated values can never be a max
			dq = dq[:len(dq)-1]
		}
		dq = append(dq, i)
		if i >= k-1 {
			out = append(out, nums[dq[0]])
		}
	}
	return out
}

// TrailingMax is MaxSlidingWindow aligned to every index: out[i] is the max
// of nums[max(0,i-k+1)..i]. Handy for charting a rolling peak line.
func TrailingMax(nums []int, k int) []int {
	if k <= 0 {
		return nil
	}
	out := make([]int, len(nums))
	dq := make([]int, 0, k)
	for i, x := range nums {
		if len(dq) > 0 && dq[0] <= i-k {
			dq = dq[1:]
		}
		for len(dq) > 0 && nums[dq[len(dq)-1]] <= x {
			dq = dq[:len(dq)-1]
		}
		dq = append(dq, i)
		out[i] = nums[dq[0]]
	}
	return out
}

// TrailingSum returns out[i] = sum(nums[max(0,i-k+1)..i]) in O(n).
func TrailingSum(nums []int, k int) []int {
	out := make([]int, len(nums))
	sum := 0
	for i, x := range nums {
		sum += x
		if i >= k {
			sum -= nums[i-k]
		}
		out[i] = sum
	}
	return out
}

// Burst is a maximal run where at least `threshold` items fall inside some
// window of length `window` (both in the same unit as the timestamps).
type Burst struct {
	StartIdx, EndIdx int   // inclusive indices into the input
	Start, End       int64 // timestamps
	Peak             int   // max items seen in a single window
}

// FindBursts runs a two-pointer sliding window over sorted timestamps and
// merges overlapping qualifying windows into bursts. O(n).
func FindBursts(ts []int64, window int64, threshold int) []Burst {
	var out []Burst
	var cur *Burst
	lo := 0
	for hi := range ts {
		for ts[hi]-ts[lo] > window {
			lo++
		}
		n := hi - lo + 1
		if n < threshold {
			continue
		}
		if cur != nil && lo <= cur.EndIdx {
			cur.EndIdx, cur.End = hi, ts[hi]
			cur.Peak = max(cur.Peak, n)
			continue
		}
		if cur != nil {
			out = append(out, *cur)
		}
		cur = &Burst{StartIdx: lo, EndIdx: hi, Start: ts[lo], End: ts[hi], Peak: n}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// DistinctBurst finds windows where the number of DISTINCT keys reaches k
// (e.g. one actor seen from >=3 source IPs inside 10 minutes). Classic
// "sliding window with a frequency map". O(n).
func DistinctBurst(ts []int64, keys []string, window int64, k int) []Burst {
	var out []Burst
	var cur *Burst
	freq := map[string]int{}
	lo := 0
	for hi := range ts {
		freq[keys[hi]]++
		for ts[hi]-ts[lo] > window {
			if freq[keys[lo]]--; freq[keys[lo]] == 0 {
				delete(freq, keys[lo])
			}
			lo++
		}
		d := len(freq)
		if d < k {
			continue
		}
		if cur != nil && lo <= cur.EndIdx {
			cur.EndIdx, cur.End = hi, ts[hi]
			cur.Peak = max(cur.Peak, d)
			continue
		}
		if cur != nil {
			out = append(out, *cur)
		}
		cur = &Burst{StartIdx: lo, EndIdx: hi, Start: ts[lo], End: ts[hi], Peak: d}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}
