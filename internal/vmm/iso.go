package vmm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"qfa/internal/events"
)

// Installation ISOs (Root/isos/<name>.iso): VMs that boot one onto a blank
// disk (CreateOptions.ISO), and their deploy into an image and a VM.
//
// A Windows ISO installs unattended in dockurr/windows (it recognizes the
// edition, writes its answer file and adds its virtio drivers); qfa adds an
// /oem/install.bat that dockurr runs at the end of the install, which
// installs what Install asks for (the virtio guest tools with the guest
// agent, kernel debugging, the debuggers) and powers the VM off. Other ISOs
// boot in qfa's own container (qemux: /boot.iso, plain UEFI) and install
// through the VM's display; the VM is powered off when done.

const (
	isoDir   = "isos"
	cacheDir = "cache"
	// WindowsInstallImage is the container image Windows ISOs install in.
	WindowsInstallImage = "dockurr/windows"
)

var isoNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,150}\.[iI][sS][oO]$`)

// InstallOptions are a Windows ISO install's extras (dockurr/windows runs
// them at the end of setup, from C:\OEM\install.bat).
type InstallOptions struct {
	// OS: "windows" (unattended) or "linux"/"other" (through the display).
	// Empty: detected from the ISO.
	OS string `json:"os,omitempty"`
	// Agent: the virtio guest tools (drivers and the QEMU guest agent, so
	// guest_exec works and kd_dump finds the crash dump header).
	Agent bool `json:"agent,omitempty"`
	// Debug: test signing, kernel debugging on COM2 (kd_attach), kernel
	// memory dumps without auto-reboot, no Windows Update or sleep.
	Debug bool `json:"debug,omitempty"`
	// Debuggers: the Windows SDK's Debugging Tools (kd.exe), so the image
	// can be a kd debugger VM (downloaded during the install: needs network).
	Debuggers bool `json:"debuggers,omitempty"`
	// User and Password of the local administrator (dockurr's defaults:
	// Docker / admin).
	User     string `json:"user,omitempty"`
	Password string `json:"-"`
}

// Deploy is what an ISO VM becomes once installed: an image, and
// optionally a VM of it. Auto finishes when the guest powers off.
type Deploy struct {
	Image       string        `json:"image"`
	Description string        `json:"description,omitempty"`
	Target      *DeployTarget `json:"target,omitempty"`
	Auto        bool          `json:"auto,omitempty"`
	// State: installing, saving, creating, done or failed.
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
	// VM is the VM created from the image.
	VM string `json:"vm,omitempty"`
}

// DeployTarget is the VM a deploy creates from its image.
type DeployTarget struct {
	Name    string `json:"name,omitempty"`
	RAM     string `json:"ram,omitempty"`
	CPUs    int    `json:"cpus,omitempty"`
	Network string `json:"network,omitempty"`
	TTL     string `json:"ttl,omitempty"`
	Pinned  bool   `json:"pinned,omitempty"`
	// Ports, Firewall and CloudInit (Linux: the installed system needs
	// cloud-init) as vm_create's.
	Ports     []PortMap  `json:"ports,omitempty"`
	Firewall  *Firewall  `json:"firewall,omitempty"`
	CloudInit *CloudInit `json:"cloud_init,omitempty"`
}

// ISO is an installation ISO in Root/isos, with what was detected in it
// and the settings suggested for installing it.
type ISO struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size_bytes"`
	Modified time.Time `json:"modified"`
	// Label is the ISO 9660 volume label; UDF: it has a UDF file system
	// (Windows media); Files: its root directory (ISO 9660 / Joliet).
	Label string   `json:"label,omitempty"`
	UDF   bool     `json:"udf,omitempty"`
	Files []string `json:"root_files,omitempty"`
	// OS: windows, linux or other; Distro: a name for it, when known.
	OS      string        `json:"os"`
	Distro  string        `json:"distro,omitempty"`
	Suggest ISOSuggestion `json:"suggest"`
	// Download: an ISO still being fetched (FetchISO).
	Download *ISODownload `json:"download,omitempty"`
	// Owner: who uploaded or fetched it (access control on); only the
	// owner and admins delete it.
	Owner string `json:"owner,omitempty"`
}

// ISOSuggestion is what an install of the ISO gets by default.
type ISOSuggestion struct {
	Name    string         `json:"name"`
	RAM     string         `json:"ram"`
	CPUs    int            `json:"cpus"`
	DiskGiB int            `json:"disk_gib"`
	Network string         `json:"network"`
	Install InstallOptions `json:"install"`
	Notes   []string       `json:"notes,omitempty"`
}

// ISODownload is the progress of a FetchISO.
type ISODownload struct {
	URL   string `json:"url"`
	Bytes int64  `json:"bytes"`
	Total int64  `json:"total,omitempty"`
	Error string `json:"error,omitempty"`
	Done  bool   `json:"done,omitempty"`
}

type isoCacheEntry struct {
	size  int64
	mtime time.Time
	iso   ISO
}

var (
	isoMu        sync.Mutex
	isoCache     = map[string]isoCacheEntry{}
	isoDownloads = map[string]*ISODownload{}
)

// ISOPath is the server-side path of an ISO in the store.
func (m *Manager) ISOPath(name string) (string, error) {
	if !isoNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid ISO name %q (letters, digits, . _ + -, ending in .iso)", name)
	}
	return filepath.Join(m.cfg.Root, isoDir, name), nil
}

// ISOs lists the store's ISOs (and downloads in progress), newest first.
func (m *Manager) ISOs() ([]ISO, error) {
	dir := filepath.Join(m.cfg.Root, isoDir)
	ents, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []ISO
	seen := map[string]bool{}
	for _, e := range ents {
		if e.IsDir() || !isoNameRe.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		iso, err := m.inspectISO(e.Name(), fi)
		if err != nil {
			m.cfg.Log.Warn("iso", "name", e.Name(), "err", err)
			continue
		}
		seen[e.Name()] = true
		out = append(out, iso)
	}
	isoMu.Lock()
	for name, d := range isoDownloads {
		if !seen[name] {
			dd := *d
			out = append(out, ISO{Name: name, Size: d.Bytes, OS: "other", Download: &dd})
		}
	}
	isoMu.Unlock()
	owners := m.isoOwners()
	for i := range out {
		out[i].Owner = owners[out[i].Name]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified.After(out[j].Modified) })
	return out, nil
}

// ISOInfo inspects one ISO of the store.
func (m *Manager) ISOInfo(name string) (*ISO, error) {
	p, err := m.ISOPath(name)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("ISO %q not found", name)
	}
	iso, err := m.inspectISO(name, fi)
	iso.Owner = m.isoOwners()[name]
	return &iso, err
}

func (m *Manager) inspectISO(name string, fi os.FileInfo) (ISO, error) {
	isoMu.Lock()
	c, ok := isoCache[name]
	isoMu.Unlock()
	if !ok || c.size != fi.Size() || !c.mtime.Equal(fi.ModTime()) {
		f, err := os.Open(filepath.Join(m.cfg.Root, isoDir, name))
		if err != nil {
			return ISO{}, err
		}
		iso := detectISO(f)
		f.Close()
		iso.Name, iso.Size, iso.Modified = name, fi.Size(), fi.ModTime()
		c = isoCacheEntry{size: fi.Size(), mtime: fi.ModTime(), iso: iso}
		isoMu.Lock()
		isoCache[name] = c
		isoMu.Unlock()
	}
	iso := c.iso
	iso.Suggest = m.suggest(iso)
	isoMu.Lock()
	if d := isoDownloads[name]; d != nil && !d.Done {
		dd := *d
		iso.Download = &dd
	}
	isoMu.Unlock()
	return iso, nil
}

// SaveISO stores an uploaded ISO (r, size bytes when known) under name.
func (m *Manager) SaveISO(ctx context.Context, name string, r io.Reader, size int64) (*ISO, error) {
	p, err := m.ISOPath(name)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(p); err == nil {
		return nil, fmt.Errorf("ISO %q already exists", name)
	}
	if size > 0 {
		if err := m.checkDisk(size, "the ISO"); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	tmp := filepath.Join(filepath.Dir(p), "."+name+".part")
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && size > 0 && n != size {
		err = fmt.Errorf("got %d of %d bytes", n, size)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	_ = os.Chmod(tmp, 0o644)
	if err := os.Rename(tmp, p); err != nil {
		return nil, err
	}
	m.setISOOwner(name, ownerOf(ctx))
	return m.ISOInfo(name)
}

// FetchISO downloads url into the store as name, in the background
// (ISOs shows the progress).
func (m *Manager) FetchISO(ctx context.Context, url, name string) error {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return errors.New("url must be http(s)")
	}
	if name == "" {
		name = filepath.Base(strings.SplitN(url, "?", 2)[0])
		if !strings.HasSuffix(strings.ToLower(name), ".iso") {
			name += ".iso"
		}
	}
	p, err := m.ISOPath(name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(p); err == nil {
		return fmt.Errorf("ISO %q already exists", name)
	}
	isoMu.Lock()
	if d := isoDownloads[name]; d != nil && !d.Done && d.Error == "" {
		isoMu.Unlock()
		return fmt.Errorf("%s is already being downloaded", name)
	}
	d := &ISODownload{URL: url}
	isoDownloads[name] = d
	isoMu.Unlock()
	go func() {
		err := m.fetchISO(context.WithoutCancel(ctx), url, name, d)
		isoMu.Lock()
		if err != nil {
			d.Error = err.Error()
		} else {
			delete(isoDownloads, name)
		}
		d.Done = true
		isoMu.Unlock()
		if err != nil {
			m.cfg.Log.Warn("iso download", "name", name, "err", err)
		}
	}()
	return nil
}

func (m *Manager) fetchISO(ctx context.Context, url, name string, d *ISODownload) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	isoMu.Lock()
	d.Total = resp.ContentLength
	isoMu.Unlock()
	_, err = m.SaveISO(ctx, name, &countingReader{r: resp.Body, d: d}, resp.ContentLength)
	return err
}

type countingReader struct {
	r io.Reader
	d *ISODownload
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	isoMu.Lock()
	c.d.Bytes += int64(n)
	isoMu.Unlock()
	return n, err
}

// DeleteISO removes an ISO from the store (not one a VM boots).
func (m *Manager) DeleteISO(name string) error {
	p, err := m.ISOPath(name)
	if err != nil {
		return err
	}
	for _, vm := range m.List() {
		if vm.ISO == name {
			return fmt.Errorf("VM %s boots %s; destroy it first", vm.ID, name)
		}
	}
	isoMu.Lock()
	delete(isoDownloads, name)
	delete(isoCache, name)
	isoMu.Unlock()
	if err := os.Remove(p); err != nil {
		return err
	}
	m.setISOOwner(name, "")
	return nil
}

// ------------------------------------------------------------ detection

// detectISO reads the volume descriptors and root directory of an ISO
// 9660 image (Joliet names when present) and guesses its OS.
func detectISO(r io.ReaderAt) ISO {
	var iso ISO
	sec := make([]byte, 2048)
	var pvdRoot, jolietRoot []byte
	for lba := int64(16); lba < 64; lba++ {
		if _, err := r.ReadAt(sec, lba*2048); err != nil {
			break
		}
		id := string(sec[1:6])
		switch {
		case id == "CD001" && sec[0] == 1:
			iso.Label = strings.TrimSpace(string(sec[40:72]))
			pvdRoot = append([]byte(nil), sec[156:190]...)
		case id == "CD001" && sec[0] == 2:
			if esc := string(sec[88:91]); esc == "%/@" || esc == "%/C" || esc == "%/E" {
				jolietRoot = append([]byte(nil), sec[156:190]...)
			}
		case id == "NSR02" || id == "NSR03":
			iso.UDF = true
		}
		if id == "CD001" && sec[0] == 255 && !iso.UDF {
			// The terminator; UDF's descriptors follow it.
			continue
		}
	}
	switch {
	case jolietRoot != nil:
		iso.Files = readISODir(r, jolietRoot, true)
	case pvdRoot != nil:
		iso.Files = readISODir(r, pvdRoot, false)
	}
	iso.OS, iso.Distro = guessOS(iso.Label, iso.Files)
	return iso
}

func readISODir(r io.ReaderAt, rec []byte, joliet bool) []string {
	lba := binary.LittleEndian.Uint32(rec[2:6])
	size := binary.LittleEndian.Uint32(rec[10:14])
	if size == 0 || size > 1<<20 {
		return nil
	}
	buf := make([]byte, size)
	if _, err := r.ReadAt(buf, int64(lba)*2048); err != nil {
		return nil
	}
	var names []string
	for off := 0; off < len(buf); {
		n := int(buf[off])
		if n == 0 {
			// Records do not cross sectors: on to the next one.
			off = (off/2048 + 1) * 2048
			continue
		}
		if off+n > len(buf) || n < 34 {
			break
		}
		nl := int(buf[off+32])
		raw := buf[off+33 : min(off+33+nl, off+n)]
		off += n
		if nl == 1 && (raw[0] == 0 || raw[0] == 1) {
			continue
		}
		var name string
		if joliet {
			u := make([]uint16, len(raw)/2)
			for i := range u {
				u[i] = binary.BigEndian.Uint16(raw[2*i:])
			}
			name = string(utf16.Decode(u))
		} else {
			name = string(raw)
		}
		name, _, _ = strings.Cut(name, ";")
		names = append(names, strings.ToUpper(strings.TrimSuffix(name, ".")))
		if len(names) >= 64 {
			break
		}
	}
	sort.Strings(names)
	return names
}

var (
	windowsLabelRe = regexp.MustCompile(`(?i)^(CCCOMA|CPBA|CPRA|CENA|CCSA|CESA|CCB|SSS|CTP|J_CCSA|GRTMUPD|GSP1RM|IR[0-9]|ESD-ISO|WIN|SV_|DV_)|X64FRE|X86FRE|A64FRE|WINDOWS`)
	distros        = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`(?i)ubuntu`), "Ubuntu"},
		{regexp.MustCompile(`(?i)debian`), "Debian"},
		{regexp.MustCompile(`(?i)fedora`), "Fedora"},
		{regexp.MustCompile(`(?i)centos`), "CentOS"},
		{regexp.MustCompile(`(?i)rocky`), "Rocky Linux"},
		{regexp.MustCompile(`(?i)alma`), "AlmaLinux"},
		{regexp.MustCompile(`(?i)^RHEL`), "Red Hat Enterprise Linux"},
		{regexp.MustCompile(`(?i)opensuse|^SLE`), "openSUSE / SUSE"},
		{regexp.MustCompile(`(?i)^ARCH_`), "Arch Linux"},
		{regexp.MustCompile(`(?i)kali`), "Kali Linux"},
		{regexp.MustCompile(`(?i)alpine`), "Alpine Linux"},
		{regexp.MustCompile(`(?i)mint`), "Linux Mint"},
		{regexp.MustCompile(`(?i)manjaro`), "Manjaro"},
		{regexp.MustCompile(`(?i)nixos`), "NixOS"},
		{regexp.MustCompile(`(?i)pop_?os`), "Pop!_OS"},
		{regexp.MustCompile(`(?i)gentoo`), "Gentoo"},
		{regexp.MustCompile(`(?i)freebsd`), "FreeBSD"},
	}
)

func guessOS(label string, files []string) (os, distro string) {
	has := func(n string) bool {
		i := sort.SearchStrings(files, n)
		return i < len(files) && files[i] == n
	}
	if has("BOOTMGR") || has("SOURCES") || windowsLabelRe.MatchString(label) {
		d := "Windows"
		switch l := strings.ToUpper(label); {
		case strings.HasPrefix(l, "SSS") || strings.Contains(l, "SERVER"):
			d = "Windows Server"
		case strings.Contains(l, "A64FRE"):
			d = "Windows (ARM64)"
		}
		return "windows", d
	}
	for _, d := range distros {
		if d.re.MatchString(label) {
			if d.name == "FreeBSD" {
				return "other", d.name
			}
			return "linux", d.name
		}
	}
	switch {
	case has("CASPER"):
		return "linux", "Ubuntu-based"
	case has("LIVE") || has(".DISK") || has("ISOLINUX") || has("LIVEOS") || has("ARCH") || has("BOOT") && has("EFI"):
		return "linux", ""
	}
	return "other", ""
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// suggest fills an install's settings from what the ISO is and what the
// host has left (qfa's limits, free disk).
func (m *Manager) suggest(iso ISO) ISOSuggestion {
	s := ISOSuggestion{Network: "isolated"}
	u := m.Usage()
	freeRAM := int64(0)
	if u.MaxRAMMiB > 0 {
		freeRAM = u.MaxRAMMiB - u.RAMMiB
	}
	freeCPUs := 0
	if u.MaxCPUs > 0 {
		freeCPUs = u.MaxCPUs - u.CPUs
	}
	ram := func(want int64) string {
		g := want
		if freeRAM > 0 && freeRAM/1024 < g {
			g = max(freeRAM/1024, 2)
		}
		return fmt.Sprintf("%dG", g)
	}
	cpus := func(want int) int {
		if freeCPUs > 0 && freeCPUs < want {
			return max(freeCPUs, 1)
		}
		return want
	}
	base := iso.Distro
	if base == "" {
		base = iso.Label
	}
	if base == "" {
		base = strings.TrimSuffix(iso.Name, filepath.Ext(iso.Name))
	}
	name := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if iso.OS == "windows" && iso.Label != "" {
		name = "windows-" + strings.Trim(slugRe.ReplaceAllString(strings.ToLower(iso.Label), "-"), "-")
	}
	if n := isoFileName(iso); n != "" {
		name = n
	}
	if len(name) > 40 {
		name = strings.Trim(name[:40], "-")
	}
	if name == "" {
		name = "installed"
	}
	s.Name = name
	switch iso.OS {
	case "windows":
		s.RAM, s.CPUs, s.DiskGiB = ram(8), cpus(4), 64
		s.Install = InstallOptions{OS: "windows", Agent: true}
		s.Notes = append(s.Notes,
			"Unattended install (dockurr/windows): edition detected from the ISO, local admin Docker / admin unless set.",
			"The virtio guest tools give the image the guest agent (guest_exec, guest_file_*) and kd_dump's crash dump header.",
			"Debug turns on test signing and kernel debugging on COM2 (kd_attach), as windows-11-dbg; debuggers add kd.exe (downloaded: needs network).",
			"Not stealth: the image keeps virtio drivers (stealth images are made by images/windows-11-stealth/build.sh).")
	case "linux":
		s.RAM, s.CPUs, s.DiskGiB = ram(4), cpus(2), 32
		s.Install = InstallOptions{OS: "linux"}
		s.Notes = append(s.Notes,
			"Installs through the VM's display (Open display); power the guest off when done, and the deploy saves the image.",
			"Install qemu-guest-agent in the guest for guest_exec and the other agent tools.",
			"The network is isolated: internet for the installer's packages, no access to the host or local networks.")
		if m.cfg.Native != nil {
			s.Network = "nat"
			s.Notes[len(s.Notes)-1] = "The network is nat: internet for the installer's packages; the guest can also reach this host and its networks."
		}
	default:
		s.RAM, s.CPUs, s.DiskGiB = ram(4), cpus(2), 32
		s.Install = InstallOptions{OS: "other"}
		if m.cfg.Native != nil {
			s.Network = "none"
		}
		s.Notes = append(s.Notes, "Unknown OS: boots the ISO in plain UEFI; install through the VM's display and power it off when done.")
	}
	if free := int64(u.DiskFree>>30) - u.MinFreeGiB; free < int64(s.DiskGiB)+int64(iso.Size>>30) {
		s.Notes = append(s.Notes, fmt.Sprintf("Only %d GiB free above qfa's reserve: the install and its image need about %d GiB.", max(free, 0), 2*s.DiskGiB/3))
	}
	return s
}

// isoNoise: words of ISO file names that say nothing about the system
// (language, architecture, media).
var isoNoise = map[string]bool{"x64": true, "x86": true, "amd64": true, "x86_64": true, "64bit": true,
	"dvd": true, "iso": true, "version": true, "editions": true, "edition": true, "release": true}

// isoLangRe: a language tag (en-us), and x86_64 before it is split.
var isoLangRe = regexp.MustCompile(`(^|[^a-z0-9])([a-z]{2}-[a-z]{2}|x86_64)([^a-z0-9]|$)`)

// isoFileName is an image name from the ISO's file name, when it names the
// system (en-us_windows_11_enterprise_ltsc_2024.iso: windows-11-enterprise-
// ltsc-2024), which Windows labels (CES_X64FREO_EN-US_DV9) do not; "" if
// it does not.
func isoFileName(iso ISO) string {
	base := strings.ToLower(strings.TrimSuffix(iso.Name, filepath.Ext(iso.Name)))
	base = isoLangRe.ReplaceAllString(isoLangRe.ReplaceAllString(base, "$1 $3"), "$1 $3")
	var words []string
	for _, w := range slugRe.Split(base, -1) {
		if w != "" && !isoNoise[w] {
			words = append(words, w)
		}
	}
	name := strings.Trim(slugRe.ReplaceAllString(strings.Join(words, "-"), "-"), "-")
	want := map[string]string{"windows": "win"}[iso.OS]
	if want == "" && iso.Distro != "" {
		want = strings.ToLower(strings.Fields(iso.Distro)[0])
	}
	if want == "" || !strings.Contains(name, want) {
		return ""
	}
	return name
}

// --------------------------------------------------------------- install

// isoImage checks an ISO VM's options and returns the image-like
// description of what it boots.
func (m *Manager) isoImage(o *CreateOptions) (*Image, error) {
	iso, err := m.ISOInfo(o.ISO)
	if err != nil {
		return nil, err
	}
	if iso.Download != nil {
		return nil, fmt.Errorf("%s is still downloading", o.ISO)
	}
	switch {
	case o.Image != "":
		return nil, errors.New("iso and image are exclusive")
	case o.Stealth || o.Kernel != "" || o.Record || o.VBS || o.HvSyndbg || o.CPU != "" || o.QemuBuild != "" || o.fork != nil || o.replay != nil:
		return nil, errors.New("an ISO VM is a plain one: no stealth, kernel, record, vbs, hv_syndbg, cpu or qemu_build (make an image of it, then a VM of that)")
	}
	if o.Install.OS == "" {
		o.Install.OS = iso.OS
	}
	img := &Image{OS: "linux", BootMode: "uefi"}
	switch o.Install.OS {
	case "windows":
		if m.cfg.Native != nil {
			return nil, errors.New("Windows ISOs install in a container (dockurr/windows) that needs a Linux host with KVM; not on this host")
		}
		img = &Image{OS: "windows", ContainerImage: WindowsInstallImage}
	case "linux", "other":
	default:
		return nil, fmt.Errorf("install os must be windows, linux or other")
	}
	if o.Install.OS != "windows" && (o.Install.Agent || o.Install.Debug || o.Install.Debuggers) {
		return nil, errors.New("agent, debug and debuggers are for Windows installs")
	}
	if o.Install.Debuggers && o.Network == "none" {
		return nil, errors.New("debuggers are downloaded during the install: it needs a network (nat or isolated)")
	}
	if o.DiskGiB == 0 {
		o.DiskGiB = map[bool]int{true: 64, false: 32}[img.OS == "windows"]
	}
	if o.Network == "" {
		o.Network = "isolated"
		if m.cfg.Native != nil {
			o.Network = "none" // nat reaches the host's networks: only when asked for
		}
	}
	o.HotplugPorts = -1
	if o.Deploy != nil {
		if !imageNameRe.MatchString(o.Deploy.Image) {
			return nil, fmt.Errorf("invalid deploy image name %q", o.Deploy.Image)
		}
		if _, err := os.Stat(filepath.Join(m.cfg.Root, "images", o.Deploy.Image+".qcow2")); err == nil {
			return nil, fmt.Errorf("image %q already exists", o.Deploy.Image)
		}
		if t := o.Deploy.Target; t != nil {
			if t.TTL != "" && t.TTL != "none" {
				if _, err := ParseDuration(t.TTL); err != nil {
					return nil, fmt.Errorf("deploy ttl: %w", err)
				}
			}
			if err := normalizePorts(t.Ports); err != nil {
				return nil, fmt.Errorf("deploy ports: %w", err)
			}
			if err := m.portsFree("", t.Ports); err != nil {
				return nil, fmt.Errorf("deploy ports: %w", err)
			}
			if t.Network == "none" && (len(t.Ports) > 0 || t.Firewall != nil) {
				return nil, errors.New("deploy: ports and a firewall need a network")
			}
			if t.Firewall != nil {
				if err := t.Firewall.normalize(); err != nil {
					return nil, fmt.Errorf("deploy firewall: %w", err)
				}
			}
			// Now, not after the install.
			if err := m.nativeCheck(img, &CreateOptions{Network: t.Network, Firewall: t.Firewall}); err != nil {
				return nil, fmt.Errorf("deploy: %w", err)
			}
			// Hashes the password now: the deploy is kept in the VM's meta.
			if err := validateCloudInit(t.CloudInit, img, false); err != nil {
				return nil, fmt.Errorf("deploy cloud-init: %w", err)
			}
		}
		o.Deploy.State, o.Deploy.Error, o.Deploy.VM = "installing", "", ""
	}
	if err := m.checkDisk(int64(o.DiskGiB)<<30/2, "an install"); err != nil {
		return nil, err
	}
	return img, nil
}

func installMeta(o CreateOptions) *InstallOptions {
	if o.ISO == "" {
		return nil
	}
	in := o.Install
	return &in
}

// isoEnv sets an ISO VM's container environment: qemux finds the ISO at
// /boot.iso (BOOT unset); dockurr/windows also its install options.
func isoEnv(env map[string]string, dir string, o CreateOptions) {
	delete(env, "BOOT")
	// The store's ISO is mounted read-only: a CD, also when it is hybrid
	// (qfa's qemux adjustment; dockurr/windows uses a CD anyway).
	env["QFA_ISO_CDROM"] = "Y"
	if o.Install.OS != "windows" {
		return
	}
	// dockurr/windows reads QEMU's output for the firmware's boot lines (to
	// press a key at "boot from CD" and to know the machine booted) and
	// stops QEMU after 30 s without them: COM1 stays qfa's socket and is
	// copied to QEMU's stdout, dockurr's pipe.
	env["SERIAL"] = "chardev:qfaserial"
	env["ARGUMENTS"] += " -chardev socket,id=qfaserial,path=" + runInGuest + "/serial.sock,server=on,wait=off,logfile=/dev/stdout"
	if o.Install.User != "" {
		env["USERNAME"] = o.Install.User
	}
	if o.Install.Password != "" {
		env["PASSWORD"] = o.Install.Password
	}
}

// isoBinds mounts an ISO VM's ISO (and a Windows install's /oem).
func isoBinds(root, dir string, o CreateOptions) []string {
	if o.ISO == "" {
		return nil
	}
	b := []string{filepath.Join(root, isoDir, o.ISO) + ":/boot.iso:ro"}
	if o.Install.OS == "windows" {
		b = append(b, filepath.Join(dir, "oem")+":/oem:ro")
	}
	return b
}

const (
	virtioToolsURL = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-guest-tools.exe"
	winSDKURL      = "https://go.microsoft.com/fwlink/?linkid=2382519"
)

// prepareInstall writes a Windows install's /oem folder: install.bat and
// the installers it runs (cached in Root/cache).
func (m *Manager) prepareInstall(ctx context.Context, dir string, o CreateOptions) error {
	if o.Install.OS != "windows" {
		return nil
	}
	oem := filepath.Join(dir, "oem")
	if err := os.MkdirAll(oem, 0o755); err != nil {
		return err
	}
	fetch := func(name, url string) error {
		src, err := m.cached(ctx, name, url)
		if err != nil {
			return err
		}
		return copyFile(filepath.Join(oem, name), src)
	}
	if o.Install.Agent {
		if err := fetch("virtio-win-guest-tools.exe", virtioToolsURL); err != nil {
			return err
		}
	}
	if o.Install.Debuggers {
		if err := fetch("winsdksetup.exe", winSDKURL); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(oem, "install.bat"), []byte(installBat(o.Install)), 0o644)
}

// cached returns Root/cache/name, downloading it from url the first time.
func (m *Manager) cached(ctx context.Context, name, url string) (string, error) {
	p := filepath.Join(m.cfg.Root, cacheDir, name)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", name, resp.Status)
	}
	tmp := p + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("download %s: %w", name, err)
	}
	return p, os.Rename(tmp, p)
}

// installBat is the script dockurr/windows runs at the end of the install
// (as C:\OEM\install.bat); powering off tells qfa the install is done.
func installBat(in InstallOptions) string {
	var b bytes.Buffer
	b.WriteString("@echo off\r\nrem qfa: run by dockurr/windows at the end of the install; powers the VM off when done.\r\n")
	b.WriteString("set LOG=C:\\OEM\\qfa-install.log\r\necho qfa install start %date% %time% > %LOG%\r\n")
	if in.Agent {
		b.WriteString("C:\\OEM\\virtio-win-guest-tools.exe /install /quiet /norestart >> %LOG% 2>&1\r\n")
		b.WriteString("echo virtio-win-guest-tools rc=%errorlevel% >> %LOG%\r\n")
		b.WriteString("sc config QEMU-GA start= auto >> %LOG% 2>&1\r\n")
	}
	if in.Debuggers {
		b.WriteString("C:\\OEM\\winsdksetup.exe /features OptionId.WindowsDesktopDebuggers /quiet /norestart /log C:\\OEM\\winsdk.log\r\n")
		b.WriteString("echo winsdksetup rc=%errorlevel% >> %LOG%\r\n")
	}
	if in.Debug {
		for _, l := range []string{
			"bcdedit /set testsigning on",
			"bcdedit /debug on",
			"bcdedit /dbgsettings serial debugport:2 baudrate:115200",
			"reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl /v AutoReboot /t REG_DWORD /d 0 /f",
			"reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 2 /f",
			"powercfg /hibernate off",
			"powercfg /change standby-timeout-ac 0",
			"powercfg /change monitor-timeout-ac 0",
			"sc config wuauserv start= disabled",
			"reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU /v NoAutoUpdate /t REG_DWORD /d 1 /f",
			"mkdir C:\\qfa",
			"powershell -NoProfile -Command \"Add-MpPreference -ExclusionPath 'C:\\qfa'\"",
		} {
			b.WriteString(l + " >> %LOG% 2>&1\r\n")
		}
	}
	b.WriteString("echo qfa install done %date% %time% >> %LOG%\r\nshutdown /s /t 10\r\n")
	return b.String()
}

// installWatch attaches to an ISO VM once QEMU is up and, for an Auto
// deploy, finishes it when the guest powers off.
func (m *Manager) installWatch(vm *VM) {
	ctx := context.Background()
	attachErr := m.attach(ctx, vm, 90*time.Minute)
	if attachErr != nil {
		vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "install_error", Source: "qfa", Detail: attachErr.Error()})
	}
	d := vm.deploy()
	if d == nil || !d.Auto || d.State != "installing" {
		return
	}
	if attachErr != nil {
		// QEMU never ran (or the server lost it): nothing was installed.
		vm.setDeploy(func(d *Deploy) { d.State, d.Error = "failed", "the install did not start: "+attachErr.Error() })
		return
	}
	for {
		time.Sleep(10 * time.Second)
		if _, err := m.Get(vm.ID); err != nil {
			return // destroyed
		}
		if d := vm.deploy(); d == nil || d.State != "installing" {
			return // finished by hand
		}
		st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
		if err != nil || st.Running {
			continue
		}
		if err := vm.installed(); err != nil {
			vm.setDeploy(func(d *Deploy) { d.State, d.Error = "failed", err.Error()+" (deploy_finish saves the disk anyway)" })
			vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "deploy_failed", Source: "qfa", Detail: err.Error()})
			return
		}
		if _, err := m.FinishDeploy(ctx, vm.ID); err != nil {
			m.cfg.Log.Warn("deploy", "vm", vm.ID, "err", err)
		}
		return
	}
}

// installed tells whether a powered-off ISO VM looks installed: dockurr's
// marker of a completed Windows install, or a disk with an OS's worth of
// data.
func (vm *VM) installed() error {
	disk := filepath.Join(vm.dir, "disk")
	if vm.OS == "windows" {
		if _, err := os.Stat(filepath.Join(disk, "windows.boot")); err != nil {
			return errors.New("the guest powered off before the Windows install completed (no windows.boot marker)")
		}
		return nil
	}
	src := filepath.Join(disk, "data.qcow2")
	fi, err := os.Stat(src)
	if err != nil || fi.Size() < 4<<20 {
		return errors.New("the guest powered off with a nearly empty disk: nothing seems installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if ok, err := bootable(ctx, src); err == nil && !ok {
		return errors.New("the guest powered off with no partition table or boot sector on its disk: nothing seems installed")
	}
	return nil
}

// bootable reports whether a qcow2 disk starts with a partition table or
// boot sector: an MBR's 0x55AA signature, or a GPT header.
func bootable(ctx context.Context, qcow2 string) (bool, error) {
	f, err := os.CreateTemp(filepath.Dir(qcow2), ".head-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	f.Close()
	defer os.Remove(tmp)
	if out, err := exec.CommandContext(ctx, "qemu-img", "dd", "-f", "qcow2", "-O", "raw", "bs=512", "count=2", "if="+qcow2, "of="+tmp).CombinedOutput(); err != nil {
		return false, fmt.Errorf("qemu-img dd: %v: %s", err, out)
	}
	b, err := os.ReadFile(tmp)
	if err != nil || len(b) < 1024 {
		return false, fmt.Errorf("the disk's first sectors: %v", err)
	}
	return b[510] == 0x55 && b[511] == 0xAA || string(b[512:520]) == "EFI PART", nil
}

func (vm *VM) deploy() *Deploy {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.Deploy == nil {
		return nil
	}
	d := *vm.Deploy
	return &d
}

func (vm *VM) setDeploy(f func(d *Deploy)) {
	vm.mu.Lock()
	if vm.Deploy != nil {
		f(vm.Deploy)
	}
	vm.mu.Unlock()
	_ = vm.saveMeta()
}

// FinishDeploy makes an installed ISO VM's disk an image (powering the VM
// off first), creates the deploy's VM of it, and destroys the ISO VM.
func (m *Manager) FinishDeploy(ctx context.Context, id string) (*Deploy, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	d := vm.deploy()
	if vm.ISO == "" || d == nil {
		return nil, errors.New("not an ISO VM with a deploy (save it with image_create_from_vm instead)")
	}
	if d.State != "installing" && d.State != "failed" {
		return d, fmt.Errorf("the deploy is %s", d.State)
	}
	fail := func(err error) (*Deploy, error) {
		vm.setDeploy(func(d *Deploy) { d.State, d.Error = "failed", err.Error() })
		vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "deploy_failed", Source: "qfa", Detail: err.Error()})
		return vm.deploy(), err
	}
	vm.setDeploy(func(d *Deploy) { d.State, d.Error = "saving", "" })
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "deploy", Source: "qfa", Detail: "saving image " + d.Image})
	desc := d.Description
	if desc == "" {
		desc = fmt.Sprintf("Installed from %s by qfa's ISO deploy.", vm.ISO)
	}
	if _, err := m.CommitImage(ctx, id, CommitOptions{Name: d.Image, Description: desc, Timeout: 3 * time.Minute}); err != nil {
		return fail(fmt.Errorf("save image: %w", err))
	}
	if t := d.Target; t != nil {
		vm.setDeploy(func(d *Deploy) { d.State = "creating" })
		co := CreateOptions{Image: d.Image, Name: t.Name, RAM: t.RAM, CPUs: t.CPUs, Network: t.Network, Pinned: t.Pinned,
			Owner: vm.Owner, Firewall: t.Firewall, CloudInit: t.CloudInit}
		if t.TTL != "" && t.TTL != "none" {
			co.TTL, _ = ParseDuration(t.TTL)
		}
		// Ports another VM took meanwhile are left out.
		if err := m.portsFree(vm.ID, t.Ports); err != nil {
			m.cfg.Log.Warn("deploy: no forwarded ports", "vm", id, "err", err)
		} else {
			co.Ports = t.Ports
		}
		nvm, err := m.Create(ctx, co)
		if err != nil {
			return fail(fmt.Errorf("image %s saved; creating its VM: %w", d.Image, err))
		}
		vm.setDeploy(func(d *Deploy) { d.VM = nvm.ID })
		nvm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "deployed", Source: "qfa", Detail: fmt.Sprintf("from %s, image %s", vm.ISO, d.Image)})
	}
	vm.setDeploy(func(d *Deploy) { d.State = "done" })
	out := vm.deploy()
	// The image holds the install; the ISO VM's disk is a copy of it.
	if err := m.Destroy(ctx, id); err != nil {
		m.cfg.Log.Warn("deploy: destroy the ISO VM", "vm", id, "err", err)
	}
	return out, nil
}

// isoParent is the image description an ISO VM's disk is saved with.
func isoParent(vm *VM) *Image {
	if vm.OS != "windows" {
		return &Image{OS: vm.OS, BootMode: "uefi", Description: "installed from " + vm.ISO}
	}
	// dockurr/windows keeps the boot mode it installed in (windows,
	// windows_secure for an interactive Windows 11 install, legacy).
	mode := "windows"
	if b, err := os.ReadFile(filepath.Join(vm.dir, "disk", "windows.mode")); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			mode = s
		}
	}
	return &Image{OS: "windows", BootMode: mode, Description: "installed from " + vm.ISO}
}

// followDeploy shows an ISO deploy in the task list: it follows the
// install until the image (and its VM) is made or the deploy fails.
// Cancelling the task destroys the install VM.
func (m *Manager) followDeploy(vm *VM) {
	d := vm.deploy()
	if d == nil || d.State == "done" || d.State == "failed" {
		return
	}
	title := fmt.Sprintf("Install of %s as image %s", vm.ISO, d.Image)
	m.StartTask(withOwner(context.Background(), vm.Owner), "iso_deploy", vm.ID, title, func(ctx context.Context, t *TaskRun) (any, error) {
		how := "through the VM's display; power the guest off when done (or deploy_finish)"
		if vm.OS == "windows" {
			how = "unattended (20 to 60 minutes)"
		}
		if !d.Auto {
			how = "through the VM's display; deploy_finish saves it"
		}
		t.Logf("installing %s in VM %s, %s", vm.ISO, vm.ID, how)
		last := d.State
		progress := map[string]float64{"installing": 0.05, "saving": 0.7, "creating": 0.9}
		t.SetProgress(progress[last])
		for {
			select {
			case <-ctx.Done():
				if d := vm.deploy(); d != nil && d.State == "installing" {
					t.Logf("cancelled: destroying the install VM")
					if err := m.Destroy(context.WithoutCancel(ctx), vm.ID); err != nil {
						t.Logf("destroy: %v", err)
					}
				}
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
			}
			d := vm.deploy()
			if d == nil {
				return nil, errors.New("the VM has no deploy any more")
			}
			if d.State != last {
				last = d.State
				switch d.State {
				case "saving":
					t.Logf("the install is done: saving the disk as image %s", d.Image)
				case "creating":
					t.Logf("image %s saved: creating its VM", d.Image)
				}
				t.SetProgress(progress[d.State])
			}
			switch d.State {
			case "done":
				if d.VM != "" {
					t.Logf("VM %s created; the install VM is removed", d.VM)
				}
				return map[string]string{"image": d.Image, "vm_id": d.VM}, nil
			case "failed":
				return nil, errors.New(d.Error)
			}
			if _, err := m.Get(vm.ID); err != nil {
				return nil, errors.New("the install VM was destroyed before the install was saved")
			}
		}
	})
}
