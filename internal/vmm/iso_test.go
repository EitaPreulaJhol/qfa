package vmm

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// fakeISO builds the descriptors and root directories of an ISO 9660
// image: a primary volume descriptor (label, root at sector 20, plain
// names), and with joliet a supplementary one (root at sector 21, UCS-2).
func fakeISO(label string, files []string, joliet, udf bool) []byte {
	img := make([]byte, 24*2048)
	root := func(lba uint32) []byte {
		r := make([]byte, 34)
		r[0] = 34
		binary.LittleEndian.PutUint32(r[2:], lba)
		binary.LittleEndian.PutUint32(r[10:], 2048)
		return r
	}
	pvd := img[16*2048:]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	copy(pvd[40:72], label+strings.Repeat(" ", 32-len(label)))
	copy(pvd[156:], root(20))
	next := 17
	if joliet {
		svd := img[next*2048:]
		svd[0] = 2
		copy(svd[1:6], "CD001")
		copy(svd[88:91], "%/E")
		copy(svd[156:], root(21))
		next++
	}
	term := img[next*2048:]
	term[0] = 255
	copy(term[1:6], "CD001")
	next++
	if udf {
		copy(img[next*2048+1:], "BEA01")
		copy(img[(next+1)*2048+1:], "NSR02")
	}
	dir := func(lba int, names []string, wide bool) {
		d := img[lba*2048:]
		off := 0
		for _, n := range append([]string{"\x00", "\x01"}, names...) {
			raw := []byte(n)
			if wide && len(n) > 1 {
				raw = nil
				for _, u := range utf16.Encode([]rune(n)) {
					raw = binary.BigEndian.AppendUint16(raw, u)
				}
			} else if len(n) > 1 {
				raw = []byte(strings.ToUpper(n) + ";1")
			}
			rl := 33 + len(raw)
			rl += rl % 2
			d[off] = byte(rl)
			d[off+32] = byte(len(raw))
			copy(d[off+33:], raw)
			off += rl
		}
	}
	dir(20, files, false)
	if joliet {
		dir(21, files, true)
	}
	return img
}

func TestDetectISO(t *testing.T) {
	cases := []struct {
		label         string
		files         []string
		joliet, udf   bool
		os, distro    string
		wantFile      string
		wantFileCount int
	}{
		{"CCCOMA_X64FRE_EN-US_DV9", []string{"bootmgr", "sources", "efi", "boot"}, true, true, "windows", "Windows", "SOURCES", 4},
		{"SSS_X64FREE_EN-US_DV9", []string{"README.TXT"}, false, true, "windows", "Windows Server", "README.TXT", 1},
		{"Ubuntu 24.04.1 LTS amd64", []string{"casper", "boot", "EFI", "pool"}, true, false, "linux", "Ubuntu", "CASPER", 4},
		{"d-live 12.7.0 gn amd64", []string{"live", "isolinux", "boot"}, false, false, "linux", "", "LIVE", 3},
		{"MYDISK", []string{"stuff"}, false, false, "other", "", "STUFF", 1},
	}
	for _, c := range cases {
		iso := detectISO(bytes.NewReader(fakeISO(c.label, c.files, c.joliet, c.udf)))
		if iso.Label != c.label || iso.UDF != c.udf || iso.OS != c.os || iso.Distro != c.distro {
			t.Errorf("%s: got label %q udf %v os %q distro %q", c.label, iso.Label, iso.UDF, iso.OS, iso.Distro)
		}
		if len(iso.Files) != c.wantFileCount || !strings.Contains(strings.Join(iso.Files, ","), c.wantFile) {
			t.Errorf("%s: root files %v", c.label, iso.Files)
		}
	}
}

func TestInstallBat(t *testing.T) {
	b := installBat(InstallOptions{OS: "windows", Agent: true, Debug: true})
	for _, want := range []string{"virtio-win-guest-tools.exe /install", "bcdedit /debug on", "debugport:2", "shutdown /s"} {
		if !strings.Contains(b, want) {
			t.Errorf("install.bat lacks %q", want)
		}
	}
	if strings.Contains(b, "winsdksetup") {
		t.Error("install.bat installs the debuggers without debuggers")
	}
	if !strings.Contains(b, "\r\n") || strings.Contains(strings.ReplaceAll(b, "\r\n", ""), "\n") {
		t.Error("install.bat must have CRLF line ends only")
	}
	if b := installBat(InstallOptions{OS: "windows"}); !strings.HasSuffix(b, "shutdown /s /t 10\r\n") || strings.Contains(b, "bcdedit") {
		t.Errorf("minimal install.bat:\n%s", b)
	}
}

func TestNICLine(t *testing.T) {
	out := "net0: index=0,type=nic,model=e1000e,macaddr=18:66:da:92:e5:19\r\n \\ hostnet0: index=0,type=tap,ifname=qemu\r\nnet1: index=0,type=nic,model=virtio-net-pci,macaddr=02:0f:44:e0:a4:c3\r\n"
	m := nicLineRe.FindAllStringSubmatch(out, -1)
	if len(m) != 2 || m[0][1] != "net0" || m[0][2] != "e1000e" || m[0][3] != "18:66:da:92:e5:19" || m[1][2] != "virtio-net-pci" {
		t.Fatalf("parsed %q", m)
	}
}

func TestISOFileName(t *testing.T) {
	for file, want := range map[string]string{
		"en-us_windows_11_enterprise_ltsc_2024.iso":                                                  "windows-11-enterprise-ltsc-2024",
		"en-us_windows_11_consumer_editions_version_25h2.iso":                                        "windows-11-consumer-25h2",
		"Win11_24H2_English_x64.iso":                                                                 "win11-24h2-english",
		"26100.1742.240906-0331.ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso": "",
	} {
		if got := isoFileName(ISO{Name: file, OS: "windows"}); got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
	if got := isoFileName(ISO{Name: "debian-12.15.0-amd64-netinst.iso", OS: "linux", Distro: "Debian"}); got != "debian-12-15-0-netinst" {
		t.Errorf("debian: %q", got)
	}
	if got := isoFileName(ISO{Name: "custom.iso", OS: "linux", Distro: "Debian"}); got != "" {
		t.Errorf("custom: %q", got)
	}
}

func TestISOEnvSerial(t *testing.T) {
	env := map[string]string{"BOOT": "x", "SERIAL": "unix:/run/qfa/serial.sock,server=on,wait=off"}
	isoEnv(env, "", CreateOptions{ISO: "w.iso", Install: InstallOptions{OS: "windows"}})
	if env["SERIAL"] != "chardev:qfaserial" || !strings.Contains(env["ARGUMENTS"], "id=qfaserial,path=/run/qfa/serial.sock") ||
		!strings.Contains(env["ARGUMENTS"], "logfile=/dev/stdout") || env["BOOT"] != "" {
		t.Errorf("windows install env: %v", env)
	}
	env = map[string]string{"SERIAL": "unix:/run/qfa/serial.sock,server=on,wait=off"}
	isoEnv(env, "", CreateOptions{ISO: "l.iso", Install: InstallOptions{OS: "linux"}})
	if env["SERIAL"] != "unix:/run/qfa/serial.sock,server=on,wait=off" || env["ARGUMENTS"] != "" {
		t.Errorf("linux install env: %v", env)
	}
}

func TestBootable(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("no qemu-img")
	}
	dir := t.TempDir()
	raw := filepath.Join(dir, "d.raw")
	q := filepath.Join(dir, "d.qcow2")
	for _, c := range []struct {
		name string
		head func(b []byte)
		want bool
	}{
		{"blank", func([]byte) {}, false},
		{"mbr", func(b []byte) { b[510], b[511] = 0x55, 0xAA }, true},
		{"gpt", func(b []byte) { copy(b[512:], "EFI PART") }, true},
	} {
		b := make([]byte, 1<<20)
		c.head(b)
		if err := os.WriteFile(raw, b, 0o644); err != nil {
			t.Fatal(err)
		}
		os.Remove(q)
		if out, err := exec.Command("qemu-img", "convert", "-f", "raw", "-O", "qcow2", raw, q).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, err := bootable(context.Background(), q)
		if err != nil || got != c.want {
			t.Errorf("%s: %v, %v; want %v", c.name, got, err, c.want)
		}
	}
}
