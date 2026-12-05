package vmm

import (
	"regexp"
	"strings"
	"testing"
)

func TestStealthIdentity(t *testing.T) {
	uuidRe := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	macRe := regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`)
	oems := map[string]bool{}
	for _, p := range append([]*CPUProfile{nil}, func() (ps []*CPUProfile) {
		for i := range cpuProfiles {
			ps = append(ps, &cpuProfiles[i])
		}
		return
	}()...) {
		for _, id := range []string{"0a1b2c3d", "deadbeef", "12345678", "fedcba98"} {
			it := newIdentity(id, p, 70)
			if again := newIdentity(id, p, 70); again != it {
				t.Fatalf("identity of %s not deterministic", id)
			}
			oems[it.sys.oem] = true
			if !uuidRe.MatchString(it.uuid) || !macRe.MatchString(it.mac) || !macRe.MatchString(it.kdnetMAC) {
				t.Errorf("%s: uuid %q mac %q kdnet %q", id, it.uuid, it.mac, it.kdnetMAC)
			}
			if strings.HasPrefix(it.mac, "52:54:00") || it.disk.gb < 70 || it.diskGiB() < 65 {
				t.Errorf("%s: mac %s disk %+v", id, it.mac, it.disk)
			}
			cfg := stealthConfig(it) + strings.Join(stealthArgs(it), "\n")
			if p != nil {
				cfg += cpuConfig(p)
			}
			for _, bad := range []string{"QEMU", "BOCHS", "BXPC", "Standard PC"} {
				if strings.Contains(cfg, bad) {
					t.Errorf("%s: config names %s:\n%s", id, bad, cfg)
				}
			}
			if !strings.Contains(cfg, `x-stealth = "on"`) || !strings.Contains(cfg, `property = "model"`) {
				t.Errorf("config lacks parts:\n%s", cfg)
			}
		}
	}
	for _, d := range diskModels {
		got := pattern(seeded("x", "t"), d.serial, 0)
		lit := strings.Map(func(c rune) rune {
			if strings.ContainsRune("#?%", c) {
				return -1
			}
			return c
		}, d.serial)
		kept := strings.Map(func(c rune) rune {
			if strings.ContainsRune(lit, c) {
				return c
			}
			return -1
		}, got)
		if len(got) != len(d.serial) || !strings.HasPrefix(kept, lit[:min(3, len(lit))]) {
			t.Errorf("serial %q from %q", got, d.serial)
		}
	}
	if len(oems) < 3 {
		t.Errorf("few OEMs picked: %v", oems)
	}
	dell := newIdentity("x", &cpuProfiles[2], 1) // ivybridge: dell or hp
	for i := 0; dell.sys.oem != "dell" && i < 50; i++ {
		dell = newIdentity(string(rune('a'+i)), &cpuProfiles[2], 1)
	}
	if !strings.HasPrefix(dell.uuid, "4C4C4544-00") {
		t.Errorf("dell uuid %s", dell.uuid)
	}
}

func TestCPUProfile(t *testing.T) {
	if p, err := cpuProfile("host"); p != nil || err != nil {
		t.Errorf("host: %v %v", p, err)
	}
	if _, err := cpuProfile("pentium-mmx"); err == nil || !strings.Contains(err.Error(), "haswell-i7-4790") {
		t.Errorf("unknown profile: %v", err)
	}
	p, err := cpuProfile("haswell-i7-4790")
	if hostCPU().vendor != "GenuineIntel" {
		t.Skip("not an Intel host")
	}
	if err != nil || p.Model != "Haswell-noTSX-IBRS" {
		t.Fatalf("%v %v", p, err)
	}
	env := map[string]string{"CPU_FLAGS": "-invtsc"}
	cpuEnv(env, p, true)
	if env["CPU_MODEL"] != "Haswell-noTSX-IBRS" || env["CPU_FLAGS"] != "-invtsc,enforce,family=6,model=60,stepping=3,+vmx" {
		t.Errorf("env %v", env)
	}
	if c := cpuConfig(p); !strings.Contains(c, `driver = "Haswell-noTSX-IBRS-x86_64-cpu"`) || !strings.Contains(c, "i7-4790 CPU @ 3.60GHz") {
		t.Errorf("cfg %s", c)
	}
}
