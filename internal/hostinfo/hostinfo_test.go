package hostinfo

import "testing"

func TestHost(t *testing.T) {
	if n := CPUs(); n < 1 {
		t.Errorf("CPUs() = %d", n)
	}
	m := Mem()
	if m.Total < 256<<20 || m.Available == 0 || m.Available > m.Total {
		t.Errorf("Mem() = %+v", m)
	}
	if l := Load1(); l < 0 || l > 10000 {
		t.Errorf("Load1() = %v", l)
	}
	CPUPercent()
	if p := CPUPercent(); p < 0 || p > 100 {
		t.Errorf("CPUPercent() = %v", p)
	}
}
