package vmm

import (
	"testing"
)

func TestTransition(t *testing.T) {
	for _, c := range []struct {
		pte uint64
		pa  uint64
		ok  bool
	}{
		{0x12345000 | 1<<11 | 0x80, 0x12345000, true},
		{0x12345000 | 1<<11 | 1<<10, 0, false}, // a prototype
		{0x12345000 | 0x80, 0, false},          // in the page file
		{0, 0, false},
	} {
		w, err := walk(0x1000, 0xffff800000000000, 4, func(pa uint64) (uint64, error) {
			if pa&^0xfff == 0x4000 {
				return c.pte, nil
			}
			return pa&^0xfff + 0x1000 | ptePresent, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if pa, ok := transition(w); ok != c.ok || ok && pa != c.pa {
			t.Errorf("PTE 0x%x: 0x%x, %v", c.pte, pa, ok)
		}
	}
}

func TestKernelModules(t *testing.T) {
	m := kernelModules("fffff80200000000\t\\SystemRoot\\b.sys\r\nfffff80100000000\ta.sys\n0\thidden.sys\nnonsense\n")
	if len(m) != 2 || m[0].Path != "a.sys" || m[1].Base != 0xfffff80200000000 {
		t.Errorf("%+v", m)
	}
}
