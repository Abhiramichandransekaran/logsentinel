// Package algo holds the LeetCode Hard techniques LogSentinel is built on.
//
// This file contains the literal LeetCode signatures (as submitted), the other
// files contain the generic versions the forensics engine actually calls.
//
//	LC 239  Sliding Window Maximum  -> monotonic deque, O(n)
//	LC 23   Merge k Sorted Lists    -> min-heap, O(N log k)
//	LC 56   Merge Intervals         -> sort + sweep, O(n log n)
//	LC 986  Interval List Intersections -> two pointers, O(n+m)
//	Module IV  Out-of-order window quantile -> counted B-tree + time heaps,
//	           O(N log K) (replaces LC 239 for the v2 detector; quantile.go)
package algo

import "container/heap"

// maxSlidingWindow is LeetCode 239.
func maxSlidingWindow(nums []int, k int) []int {
	return MaxSlidingWindow(nums, k)
}

// ListNode is LeetCode's singly linked list.
type ListNode struct {
	Val  int
	Next *ListNode
}

type nodeHeap []*ListNode

func (h nodeHeap) Len() int           { return len(h) }
func (h nodeHeap) Less(i, j int) bool { return h[i].Val < h[j].Val }
func (h nodeHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *nodeHeap) Push(x any)        { *h = append(*h, x.(*ListNode)) }
func (h *nodeHeap) Pop() any {
	old := *h
	n := old[len(old)-1]
	*h = old[:len(old)-1]
	return n
}

// mergeKLists is LeetCode 23.
func mergeKLists(lists []*ListNode) *ListNode {
	h := &nodeHeap{}
	for _, l := range lists {
		if l != nil {
			*h = append(*h, l)
		}
	}
	heap.Init(h)
	dummy := &ListNode{}
	tail := dummy
	for h.Len() > 0 {
		n := heap.Pop(h).(*ListNode)
		tail.Next = n
		tail = n
		if n.Next != nil {
			heap.Push(h, n.Next)
		}
	}
	return dummy.Next
}

// merge is LeetCode 56 (intervals as [start,end] pairs).
func merge(intervals [][]int) [][]int {
	in := make([]Interval, len(intervals))
	for i, iv := range intervals {
		in[i] = Interval{Start: int64(iv[0]), End: int64(iv[1])}
	}
	out := [][]int{}
	for _, iv := range MergeIntervals(in) {
		out = append(out, []int{int(iv.Start), int(iv.End)})
	}
	return out
}
