package fuzz

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// model is examples/linux/qfa_fuzz's second bug: arm, then write "go!".
// It returns the places reached and the comparisons made.
func model(in []byte) (edges []int, cmps []Cmp, crash bool) {
	armed := false
	for _, o := range ParseOps(in, 1) {
		switch o.Call {
		case 0:
			armed = true
			edges = append(edges, 1)
		case 1:
			if len(o.Data) < 3 {
				edges = append(edges, 2)
				continue
			}
			edges = append(edges, 3)
			if !armed {
				continue
			}
			for i, c := range []byte("go!") {
				edges = append(edges, 4+i)
				cmps = append(cmps, Cmp{Size: 1, Const: true, A: uint64(c), B: uint64(o.Data[i])})
				if o.Data[i] != c {
					break
				}
				crash = i == 2
			}
			if crash {
				return
			}
		}
	}
	return
}

// The bug is found whatever the seed: no luck, or lack of it, at the start
// keeps the fuzzer from getting there.
func TestFinds(t *testing.T) {
	hist := []int{}
	for seed := range uint64(200) {
		m := &Mutator{R: rand.New(rand.NewPCG(seed, 1)), MaxLen: 4096, Ioctls: 1}
		seen := map[int]bool{}
		var corpus, hints [][]byte
		run := func(in []byte, seedIn bool) bool {
			e, c, crash := model(in)
			fresh := seedIn
			for _, x := range e {
				if !seen[x] {
					seen[x], fresh = true, true
				}
			}
			if fresh && !crash {
				corpus = append(corpus, slices.Clone(in))
				hints = append(hints, m.Hints(in, c, 1000)...)
			}
			return crash
		}
		run(EncodeOps([]Op{{Call: 0, Data: make([]byte, 64)}}), true)
		run(EncodeOps([]Op{{Call: 1, Data: make([]byte, 64)}}), true)
		pick := func() []byte {
			n := len(corpus)
			if m.R.IntN(2) == 0 {
				return corpus[n-1-m.R.IntN(min(n, 8))]
			}
			return corpus[m.R.IntN(n)]
		}
		n := 0
		for ; n < 20000; n++ {
			var in []byte
			if len(hints) > 0 && n%2 == 0 {
				in, hints = hints[len(hints)-1], hints[:len(hints)-1]
			} else {
				in = m.Mutate(pick(), pick())
			}
			if run(in[:min(len(in), m.MaxLen)], false) {
				break
			}
		}
		if n == 20000 {
			t.Errorf("seed %d: not found; reached %v, corpus %d", seed, seen, len(corpus))
		}
		hist = append(hist, n)
	}
	slices.Sort(hist)
	t.Logf("median %d, 90%% %d, max %d", hist[100], hist[180], hist[199])
}
