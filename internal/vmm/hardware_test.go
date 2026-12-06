package vmm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHardwareArgs(t *testing.T) {
	if a := hardwareArgs(nil, nil); len(a) != 0 {
		t.Fatalf("no hardware: %q", a)
	}
	a := strings.Join(hardwareArgs([]Disk{{ID: 1, GiB: 8, Bus: "virtio"}, {ID: 2, GiB: 4, Bus: "sata"}}, &CDROM{ISO: "x.iso", Boot: true}), "\n")
	for _, want := range []string{
		"-device\nich9-ahci,id=qfaahci",
		"file=/isos/x.iso", "ide-cd,drive=qfacd,id=qfacd0,bus=qfaahci.0,bootindex=1",
		"file=/storage/qfa-disk1.qcow2", "virtio-blk-pci,drive=qfadisk1",
		"file=/storage/qfa-disk2.qcow2", "ide-hd,drive=qfadisk2,id=qfadisk2dev,bus=qfaahci.1",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("args lack %q:\n%s", want, a)
		}
	}
	// An empty drive: no file; virtio disks alone: no AHCI controller.
	a = strings.Join(hardwareArgs(nil, &CDROM{}), " ")
	if strings.Contains(a, "file=") || !strings.Contains(a, "bootindex=10") {
		t.Errorf("empty drive: %s", a)
	}
	if a = strings.Join(hardwareArgs([]Disk{{ID: 1, GiB: 1, Bus: "virtio"}}, nil), " "); strings.Contains(a, "ahci") {
		t.Errorf("virtio disk only: %s", a)
	}
}

func TestValidateHardware(t *testing.T) {
	ok := []Disk{{ID: 1, GiB: 8, Bus: "sata"}}
	if err := validateHardware(ok, &CDROM{ISO: "a.iso"}, true); err != nil {
		t.Error(err)
	}
	for name, c := range map[string]struct {
		disks   []Disk
		cd      *CDROM
		stealth bool
	}{
		"virtio on stealth": {[]Disk{{ID: 1, GiB: 8, Bus: "virtio"}}, nil, true},
		"bad bus":           {[]Disk{{ID: 1, GiB: 8, Bus: "scsi"}}, nil, false},
		"zero size":         {[]Disk{{ID: 1, GiB: 0, Bus: "sata"}}, nil, false},
		"6 sata":            {[]Disk{{1, 1, "sata"}, {2, 1, "sata"}, {3, 1, "sata"}, {4, 1, "sata"}, {5, 1, "sata"}, {6, 1, "sata"}}, nil, false},
		"bad iso":           {nil, &CDROM{ISO: "../etc/passwd"}, false},
	} {
		if err := validateHardware(c.disks, c.cd, c.stealth); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTags(t *testing.T) {
	for _, ok := range []string{"win", "k8s-node", "v1.2_x"} {
		if !tagRe.MatchString(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "Win", "a b", "-x", strings.Repeat("a", 33)} {
		if tagRe.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCloneDisks(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("no qemu-img")
	}
	src, dst := t.TempDir(), t.TempDir()
	if out, err := exec.Command("qemu-img", "create", "-q", "-f", "qcow2", filepath.Join(src, "data.qcow2"), "1G").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	_ = exec.Command("qemu-img", "snapshot", "-c", "s1", filepath.Join(src, "data.qcow2")).Run()
	for name, b := range map[string]string{"uefi.vars": "vars", "qemu.mac": "02:00:00:00:00:01"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := cloneDisks(context.Background(), src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "uefi.vars")); string(b) != "vars" {
		t.Error("firmware variables not copied")
	}
	if _, err := os.Stat(filepath.Join(dst, "qemu.mac")); err == nil {
		t.Error("the MAC file was copied")
	}
	out, err := exec.Command("qemu-img", "snapshot", "-l", filepath.Join(dst, "data.qcow2")).CombinedOutput()
	if err != nil || strings.Contains(string(out), "s1") {
		t.Errorf("clone's snapshots: %v %s", err, out)
	}
}
