package vmm

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

func TestStealthIdentity(t *testing.T) {
	uuidRe := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	macRe := regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`)
	oems := map[string]bool{}
	for _, p := range append([]*CPUProfile{hostProfile(hostCPUInfo{vendor: "GenuineIntel", brand: "Intel(R) Xeon(R) CPU E5-2667 v4 @ 3.20GHz", model: 79, threads: 16, mhz: 3200, l3KB: 25600})}, func() (ps []*CPUProfile) {
		for i := range cpuProfiles {
			ps = append(ps, &cpuProfiles[i])
		}
		return
	}()...) {
		for _, id := range []string{"0a1b2c3d", "deadbeef", "12345678", "fedcba98"} {
			it := newIdentity(id, p, 4, 70)
			if again := newIdentity(id, p, 4, 70); again != it {
				t.Fatalf("identity of %s not deterministic", id)
			}
			oems[it.sys.oem] = true
			if it.cpu.hostBridge == 0 || it.cpu.gpu[0] == 0 || it.cpu.gpu[1] == 0 {
				t.Fatalf("%s: host bridge %x gpu %x", p.Name, it.cpu.hostBridge, it.cpu.gpu)
			}
			if cs := it.sys.chipset; cs == nil || cs.lpc == 0 || cs.ahci == 0 || cs.smbus == 0 || cs.hda == 0 || cs.rootPort == 0 || it.sys.codec>>16 == 0 {
				t.Fatalf("%s/%s: chipset %+v codec %x", p.Name, it.sys.board, it.sys.chipset, it.sys.codec)
			}
			if cfg := stealthConfig(it, true); !strings.Contains(cfg, fmt.Sprintf("value = \"0x%04x\"", it.sys.chipset.lpc)) || !strings.Contains(cfg, "hda-duplex") {
				t.Fatalf("%s: config without the chipset:\n%s", p.Name, cfg)
			}
			if !uuidRe.MatchString(it.uuid) || !macRe.MatchString(it.mac) || !macRe.MatchString(it.kdnetMAC) {
				t.Errorf("%s: uuid %q mac %q kdnet %q", id, it.uuid, it.mac, it.kdnetMAC)
			}
			if strings.HasPrefix(it.mac, "52:54:00") || it.disk.gb < 70 || it.diskGiB() < 65 {
				t.Errorf("%s: mac %s disk %+v", id, it.mac, it.disk)
			}
			args, blobs := stealthSMBIOS(it, "/run/qfa", 4, true, 16384)
			cfg := stealthConfig(it, true) + strings.Join(args, "\n") + cpuConfig(p)
			for name, b := range blobs {
				if !strings.Contains(cfg, "file=/run/qfa/"+name) || int(b[1]) < 4 || b[len(b)-1] != 0 || b[len(b)-2] != 0 {
					t.Errorf("blob %s: % x", name, b)
				}
			}
			if !strings.Contains(cfg, "pci_device=qfa_hp3") || !strings.Contains(cfg, "x-l3-cache-handle=12290") || !strings.Contains(cfg, `"x-edid-name"`) {
				t.Errorf("smbios args lack parts:\n%s", cfg)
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
	if b := smbiosCache(hL3, "L3 Cache", 3, 35840, 6, 0x0E); len(b) != 0x1B+len("L3 Cache")+2 || b[1] != 0x1B || b[7] != 0x30 || b[8] != 0x82 {
		t.Errorf("type 7: % x", b) // 35840K in 64K units: 560 = 0x230, with bit 15
	}
	if b := smbiosFan(hCPUFan, hCPUTemp, "CPU Fan", 1); b[1] != 0x0F || b[4] != 0x20 || b[5] != 0x30 {
		t.Errorf("type 27: % x", b)
	}
	if len(oems) < 3 {
		t.Errorf("few OEMs picked: %v", oems)
	}
	dell := newIdentity("x", &cpuProfiles[4], 4, 1) // ivybridge-i5-3470: dell, hp or lenovo
	for i := 0; dell.sys.oem != "dell" && i < 50; i++ {
		dell = newIdentity(string(rune('a'+i)), &cpuProfiles[4], 4, 1)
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
	broadwellEP := hostCPUInfo{vendor: "GenuineIntel", brand: "Intel(R) Xeon(R) CPU E5-2667 v4 @ 3.20GHz", model: 79, gen: 5, mhz: 3200, threads: 16}
	if p := autoProfile(broadwellEP); p == nil || p.Name != "haswell-i5-4570" {
		t.Errorf("auto profile on a 3.2 GHz Broadwell-EP: %v", p)
	}
	ivy := hostCPUInfo{vendor: "GenuineIntel", model: 58, gen: 3, mhz: 3400, threads: 4}
	for i := range cpuProfiles {
		if p := &cpuProfiles[i]; (runsOn(p, ivy) == nil) != (p.gen <= 3) {
			t.Errorf("%s on an Ivy Bridge host: %v", p.Name, runsOn(p, ivy))
		}
	}
	if p := autoProfile(ivy); p == nil || p.Name != "ivybridge-i5-3570" {
		t.Errorf("auto profile on a 3.4 GHz Ivy Bridge: %v", p)
	}
	if runsOn(&cpuProfiles[0], hostCPUInfo{vendor: "AuthenticAMD"}) == nil {
		t.Error("an Intel profile on an AMD host")
	}
	var i7, xeon *CPUProfile
	for i := range cpuProfiles {
		switch cpuProfiles[i].Name {
		case "haswell-i7-4790":
			i7 = &cpuProfiles[i]
		case "broadwell-xeon-e5-2690v4":
			xeon = &cpuProfiles[i]
		}
	}
	for _, c := range []struct {
		p                 *CPUProfile
		cpus, host        int
		n, cores, threads int
	}{
		{i7, 0, 16, 8, 4, 2}, {i7, 4, 16, 4, 2, 2}, {i7, 3, 16, 3, 3, 1},
		{xeon, 0, 16, 16, 8, 2}, {xeon, 0, 64, 28, 14, 2},
	} {
		if n, co, th := topology(c.p, c.cpus, c.host); n != c.n || co != c.cores || th != c.threads {
			t.Errorf("%s cpus=%d host=%d: %d/%d/%d", c.p.Name, c.cpus, c.host, n, co, th)
		}
	}
	env := map[string]string{"CPU_FLAGS": "-invtsc"}
	cpuEnv(env, i7, true, 8, 4, 2)
	if env["CPU_MODEL"] != "Haswell-noTSX-IBRS" || env["CPU_FLAGS"] != "-invtsc,enforce,family=6,model=60,stepping=3,x-l2-cache-kb=256,x-l2-cache-ways=8,x-l3-cache-kb=8192,x-l3-cache-ways=16,+vmx" || env["SMP"] != "8,sockets=1,dies=1,cores=4,threads=2" {
		t.Errorf("env %v", env)
	}
	if c := cpuConfig(i7); !strings.Contains(c, `driver = "Haswell-noTSX-IBRS-x86_64-cpu"`) || !strings.Contains(c, "i7-4790 CPU @ 3.60GHz") {
		t.Errorf("cfg %s", c)
	}
	if brandMHz("Intel(R) Core(TM) i7 CPU       X 980  @ 3.33GHz") != 3330 {
		t.Error("brandMHz")
	}
}

func TestPMProfiles(t *testing.T) {
	for _, p := range cpuProfiles {
		d, ok := pmProfiles[p.Name]
		if !ok {
			t.Errorf("%s: no power data", p.Name)
			continue
		}
		bus := 100
		if p.gen == 1 {
			bus = 133
		}
		if got := d.base * bus; got < p.MHz-50 || got > p.MHz+50 {
			t.Errorf("%s: base ratio %d x %d MHz = %d, brand says %d", p.Name, d.base, bus, got, p.MHz)
		}
		if d.min >= d.base || len(d.turbo) == 0 || d.turbo[0] <= d.base || d.ucode == 0 {
			t.Errorf("%s: implausible %+v", p.Name, d)
		}
		f := pmFlags(&p)
		if !strings.Contains(f, "x-pm-ratio-base=") || !strings.Contains(f, "ucode-rev=0x") {
			t.Errorf("%s: flags %q", p.Name, f)
		}
	}
}

func TestOnboardChipsets(t *testing.T) {
	for _, p := range cpuProfiles {
		for _, sys := range p.systems {
			cs := sys.chipset
			if cs.ehci[0] == 0 || cs.ehci[1] == 0 {
				t.Errorf("%s: %s has no EHCI ids", p.Name, cs.name)
			}
			if cs.uhci[0] == 0 && (cs.rmh[0] == 0 || cs.mei == 0) {
				t.Errorf("%s: %s has neither UHCI nor hubs and ME", p.Name, cs.name)
			}
			if _, ok := keyboards[sys.oem]; !ok {
				t.Errorf("%s: no keyboard for %s", p.Name, sys.oem)
			}
		}
	}
}

func TestTPMModels(t *testing.T) {
	for _, m := range []*tpmModel{nuvotonNPCT650, infineonSLB9665} {
		if l := len(m.manufacturer); l == 0 || l > 4 || len(m.vendor) > 16 || m.vid == 0 {
			t.Errorf("%s: bad ids", m.name)
		}
	}
}

func TestSMARTData(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	all := append([]diskModel{}, diskModels...)
	for _, d := range all {
		if d.smart == "" || smartOffline(d) == "" || d.oui == 0 || d.ataMajor == 0 || d.transport == 0 {
			t.Errorf("%s: incomplete", d.model)
			continue
		}
		for i := 0; i < 50; i++ {
			w := newDiskWear(r, d)
			attrs := smartData(d, w)
			if len(attrs) == 0 || len(attrs) > 30 {
				t.Fatalf("%s: %d attributes", d.model, len(attrs))
			}
			hasPOH := false
			for _, a := range attrs {
				hasPOH = hasPOH || a.id == 9
				if a.value < 0 || a.value > 253 || a.worst < 0 || a.worst > 253 || a.raw >= 1<<48 {
					t.Errorf("%s: attribute %d out of range: %+v", d.model, a.id, a)
				}
			}
			if !hasPOH {
				t.Errorf("%s: no power-on hours", d.model)
			}
		}
	}
}

func TestMemoryLayout(t *testing.T) {
	for i := range cpuProfiles {
		p := &cpuProfiles[i]
		for _, sys := range p.systems {
			cs := sys.chipset
			if cs.tolud == 0 || cs.tolud > cs.mmcfg || cs.stolenMiB <= 0 {
				t.Errorf("%s: bad memory map %+v", cs.name, cs)
			}
			it := identity{cpu: p, sys: sys, memSerial: "12345678"}
			slots := it.memSlots()
			if len(slots)%2 != 0 || len(slots) < 4 {
				t.Errorf("%s %s: %d slots", sys.oem, sys.board, len(slots))
			}
			for _, ram := range []int64{4096, 8192, 16384, 32768} {
				sizes, part := it.memModules(ram)
				if sizes == nil {
					t.Errorf("%s %s: no modules for %d MiB", sys.oem, sys.board, ram)
					continue
				}
				var sum int64
				for _, s := range sizes {
					sum += s
				}
				if sum != ram || part.part == "" {
					t.Errorf("%s %s: %v (%s) for %d MiB", sys.oem, sys.board, sizes, part.part, ram)
				}
			}
			if s, _ := it.memModules(6000); s != nil {
				t.Errorf("%s: modules for 6000 MiB", sys.board)
			}
			args, _ := stealthSMBIOS(it, "/run/qfa", 2, true, 8192)
			if !strings.Contains(strings.Join(args, " "), "x-slots=") {
				t.Errorf("%s: no x-slots", sys.board)
			}
		}
	}
	if ich10r.ovmfCode() != "OVMF_CODE_4M.qfa.fd" || q87.ovmfCode() != "OVMF_CODE_4M.qfa-f8.fd" || c612.ovmfCode() != "OVMF_CODE_4M.qfa-80.fd" {
		t.Error("OVMF builds")
	}
}
