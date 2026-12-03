package vmm

import "testing"

func TestLineRanges(t *testing.T) {
	got := lineRanges(map[int]bool{3: true, 4: true, 5: true, 9: true, 11: true, 12: true})
	if got != "3-5,9,11-12" {
		t.Fatalf("got %q", got)
	}
}
