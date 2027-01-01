package vmm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// The OS catalog and QuickCreate: a VM from nothing in one call, for people
// (the web UI's New VM page) and agents (vm_quick_create) alike. The
// catalog's systems are the distributions' own cloud images; the first VM
// of one downloads it as a base image, the next start from that at once.

// CatalogOS is a system QuickCreate can make a VM of.
type CatalogOS struct {
	ID          string `json:"id"` // also the name of its base image
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	// DownloadMiB: about what the first VM downloads.
	DownloadMiB int    `json:"download_mib"`
	URL         string `json:"url"`
	// Sums: the distribution's checksum file, which the download must match.
	Sums string `json:"sums"`
	// Ready: the base image is here: no download.
	Ready bool `json:"ready"`
}

var catalog = []CatalogOS{
	{ID: "debian-13", Name: "Debian", Version: "13 (trixie)", Description: "Stable and small: a good default.", DownloadMiB: 330,
		URL: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2", Sums: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS"},
	{ID: "ubuntu-26.04", Name: "Ubuntu Server", Version: "26.04 LTS", Description: "Newest long-term release; wide software support.", DownloadMiB: 810,
		URL: "https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img", Sums: "https://cloud-images.ubuntu.com/resolute/current/SHA256SUMS"},
	{ID: "ubuntu-24.04", Name: "Ubuntu Server", Version: "24.04 LTS", Description: "The previous long-term release.", DownloadMiB: 580,
		URL: "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img", Sums: "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS"},
	{ID: "fedora-45", Name: "Fedora Cloud", Version: "45", Description: "Recent kernel and toolchains.", DownloadMiB: 580,
		URL:  "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2",
		Sums: "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-45-1.4-x86_64-CHECKSUM"},
	{ID: "rocky-9", Name: "Rocky Linux", Version: "9", Description: "Compatible with Red Hat Enterprise Linux.", DownloadMiB: 620,
		URL:  "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
		Sums: "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2.CHECKSUM"},
	{ID: "arch", Name: "Arch Linux", Version: "rolling", Description: "The latest of everything.", DownloadMiB: 540,
		URL: "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2", Sums: "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2.SHA256"},
	{ID: "debian-12", Name: "Debian", Version: "12 (bookworm)", Description: "The previous stable release.", DownloadMiB: 340,
		URL: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2", Sums: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS"},
}

// VMSize is a hardware preset.
type VMSize struct {
	ID      string `json:"id"`
	CPUs    int    `json:"cpus"`
	RAM     string `json:"ram"`
	DiskGiB int    `json:"disk_gib"`
	Use     string `json:"use"`
}

// VMSizes are QuickCreate's presets.
var VMSizes = []VMSize{
	{ID: "small", CPUs: 1, RAM: "2G", DiskGiB: 10, Use: "a service, a quick test"},
	{ID: "medium", CPUs: 2, RAM: "4G", DiskGiB: 20, Use: "everyday work"},
	{ID: "large", CPUs: 4, RAM: "8G", DiskGiB: 40, Use: "builds, databases"},
}

// Catalog lists the systems, saying which are already here.
func (m *Manager) Catalog() []CatalogOS {
	out := append([]CatalogOS(nil), catalog...)
	for i := range out {
		_, err := os.Stat(m.imagePath(out[i].ID, ".qcow2"))
		out[i].Ready = err == nil
	}
	return out
}

// QuickOptions is what a person or an agent has to say to get a VM: a
// system. The rest has defaults.
type QuickOptions struct {
	OS       string // a catalog id, or
	Image    string // a base image of the store
	Name     string // default: the system's id and a number
	Size     string // small, medium (default) or large
	CPUs     int    // these override the size's
	RAM      string
	DiskGiB  int
	Network  string // default: the first of Host().Networks
	User     string // default qfa, when there is a password or key
	Password string
	SSHKeys  []string
	Packages []string
	RunCmd   []string
	TTL      time.Duration
	Pinned   bool
}

// QuickResult is a ready VM and the ways into it.
type QuickResult struct {
	VMID    string `json:"vm_id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	Network string `json:"network"`
	User    string `json:"user,omitempty"`
	// SSH is the command that signs in (network, and a password or key).
	SSH string `json:"ssh,omitempty"`
	// Agent: the guest agent answers: guest_exec works.
	Agent bool   `json:"guest_agent"`
	Note  string `json:"note,omitempty"`
}

// Steps of a QuickCreate task (Task.Step).
const (
	stepDownload = "download"
	stepCreate   = "create"
	stepBoot     = "boot"
	stepReady    = "ready"
)

// QuickCreate checks o and starts the task that makes the VM: it downloads
// the system if it is not here yet, creates the VM and waits until it is
// up. The task's VM is set as soon as there is one.
func (m *Manager) QuickCreate(ctx context.Context, o QuickOptions) (*Task, error) {
	var sys *CatalogOS
	switch {
	case (o.OS == "") == (o.Image == ""):
		return nil, errors.New("give os (os_catalog lists them) or image (vm_list_images), one of them")
	case o.OS != "":
		for _, c := range m.Catalog() {
			if c.ID == o.OS {
				sys = &c
			}
		}
		if sys == nil {
			var ids []string
			for _, c := range catalog {
				ids = append(ids, c.ID)
			}
			return nil, fmt.Errorf("no system %q in the catalog: %s", o.OS, strings.Join(ids, ", "))
		}
		o.Image = sys.ID
	}
	img := &Image{Name: o.Image, OS: "linux", CloudInit: true}
	if sys == nil || sys.Ready {
		var err error
		if img, err = m.image(ctx, o.Image); err != nil {
			return nil, err
		}
	}
	if o.Size == "" {
		o.Size = "medium"
	}
	known := false
	for _, s := range VMSizes {
		if s.ID == o.Size {
			known = true
			if o.CPUs == 0 {
				o.CPUs = s.CPUs
			}
			o.RAM = firstNonEmpty(o.RAM, s.RAM)
			if o.DiskGiB == 0 {
				o.DiskGiB = s.DiskGiB
			}
		}
	}
	if !known {
		return nil, fmt.Errorf("size %q: small, medium or large", o.Size)
	}
	o.Network = firstNonEmpty(o.Network, m.Host().Networks[0])
	co := CreateOptions{Image: o.Image, RAM: o.RAM, CPUs: o.CPUs, DiskGiB: o.DiskGiB, Network: o.Network, TTL: o.TTL, Pinned: o.Pinned}
	login := o.Password != "" || len(o.SSHKeys) > 0
	if img.CloudInit && img.OS == "linux" {
		if login {
			o.User = firstNonEmpty(o.User, "qfa")
		}
		ci := &CloudInit{User: o.User, Password: o.Password, SSHKeys: o.SSHKeys, Packages: o.Packages, RunCmd: o.RunCmd}
		if o.Network == "none" {
			if len(o.Packages) > 0 {
				return nil, errors.New("packages need a network")
			}
			ci.Agent = new(bool) // it could not be downloaded
		}
		if err := ci.normalize(); err != nil {
			return nil, err
		}
		co.CloudInit = ci
	} else if login || o.User != "" || len(o.Packages) > 0 || len(o.RunCmd) > 0 {
		return nil, fmt.Errorf("image %s is not a cloud image: a user, keys, packages and commands cannot be set up in it", o.Image)
	}
	// What cannot work fails now, not after a download.
	probe := co
	if _, err := m.plan(img, &probe, "00000000"); err != nil {
		return nil, err
	}
	if err := m.precheck(o.RAM, o.CPUs, 1); err != nil {
		return nil, err
	}
	co.Name = firstNonEmpty(strings.TrimSpace(o.Name), m.freeName(o.Image))
	title := fmt.Sprintf("New VM %s (%s)", co.Name, o.Image)
	return m.StartTask(ctx, "vm_create", "", title, func(ctx context.Context, t *TaskRun) (any, error) {
		return m.quickCreate(ctx, t, sys, co, login)
	}), nil
}

func (m *Manager) quickCreate(ctx context.Context, t *TaskRun, sys *CatalogOS, co CreateOptions, login bool) (*QuickResult, error) {
	if sys != nil {
		t.setStep(stepDownload)
		if err := m.ensureCatalogImage(ctx, t, sys); err != nil {
			return nil, err
		}
	}
	t.setStep(stepCreate)
	t.SetProgress(0.8)
	t.Logf("creating %s: %d vCPU, %s RAM, %d GiB disk, network %s", co.Name, co.CPUs, co.RAM, co.DiskGiB, co.Network)
	res := &QuickResult{Name: co.Name, Image: co.Image, Network: co.Network}
	if login && co.Network != "none" {
		port, release := m.freeHostPort(2222)
		defer release()
		co.Ports = []PortMap{{HostPort: port, GuestPort: 22, Comment: "SSH"}}
		res.SSH = fmt.Sprintf("ssh -p %d %s@127.0.0.1", port, co.CloudInit.User)
	}
	if co.CloudInit != nil {
		res.User = co.CloudInit.User
	}
	vm, err := m.Create(ctx, co)
	if err != nil {
		return nil, err
	}
	res.VMID = vm.ID
	t.SetVM(vm.ID)
	t.setStep(stepBoot)
	t.SetProgress(0.85)
	t.Logf("VM %s started: waiting for its first boot", vm.ID)
	agent, up, err := m.waitUp(ctx, vm, co)
	if err != nil {
		if ctx.Err() != nil {
			t.Logf("cancelled: destroying VM %s", vm.ID)
			_ = m.Destroy(context.WithoutCancel(ctx), vm.ID)
		}
		return nil, err
	}
	res.Agent = agent
	switch {
	case agent:
		t.Logf("up: the guest agent answers")
	case up && co.CloudInit != nil && co.CloudInit.agent():
		res.Note = "The system is up; its guest agent is still being installed or did not install (vm_status guest_agent tells)."
	case up:
		res.Note = "The system is up, without a guest agent: use its console or SSH."
	default:
		res.Note = "The VM runs, but showed no login prompt yet: look at its display or console."
	}
	if res.Note != "" {
		t.Logf("%s", res.Note)
	}
	t.setStep(stepReady)
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "ready", Source: "qfa", Detail: firstNonEmpty(res.Note, "first boot done, guest agent up")})
	return res, nil
}

// loginRe is a login prompt; kernel and cloud-init messages ("[  12.3] ...")
// may follow it on the line.
var loginRe = regexp.MustCompile(`(?m)login: ?($|\[ *\d)`)

const (
	bootWait  = 5 * time.Minute // for a login prompt or the agent
	agentWait = 3 * time.Minute // more for the agent, once there is a prompt
)

// waitUp waits for a new VM's guest agent, or, when it has none coming, for
// its login prompt.
func (m *Manager) waitUp(ctx context.Context, vm *VM, co CreateOptions) (agent, up bool, err error) {
	hasAgent := co.CloudInit == nil || co.CloudInit.agent()
	bootWait, agentWait := bootWait, agentWait
	if vm.Accel == "tcg" { // emulated: several times slower
		bootWait, agentWait = 3*bootWait, 3*agentWait
	}
	con, err := vm.Console()
	if err != nil {
		return false, false, err
	}
	prompt := make(chan struct{})
	wctx, cancel := context.WithTimeout(ctx, bootWait)
	defer cancel()
	go func() {
		if _, _, err := con.WaitFor(wctx, 0, loginRe); err == nil {
			close(prompt)
		}
	}()
	seen := prompt
	deadline := time.After(bootWait)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, up, ctx.Err()
		case <-seen:
			up, seen = true, nil
			if !hasAgent {
				return false, true, nil
			}
			deadline = time.After(agentWait)
		case <-deadline:
			return false, up, nil
		case <-tick.C:
			if _, err := vm.QMP(); err != nil {
				return false, up, fmt.Errorf("VM %s stopped during its first boot: %w", vm.ID, err)
			}
			if hasAgent {
				pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				err := vm.QGA().Ping(pctx)
				cancel()
				if err == nil {
					return true, true, nil
				}
			}
		}
	}
}

// ensureCatalogImage downloads a system's base image if it is not here; VMs
// asked for meanwhile wait for the same download.
func (m *Manager) ensureCatalogImage(ctx context.Context, t *TaskRun, sys *CatalogOS) error {
	have := func() bool { _, err := os.Stat(m.imagePath(sys.ID, ".qcow2")); return err == nil }
	v, _ := m.imports.LoadOrStore(sys.ID, make(chan struct{}, 1))
	sem := v.(chan struct{})
	if !have() {
		t.Logf("%s %s is not here yet", sys.Name, sys.Version)
	}
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-sem }()
	if have() {
		t.Logf("base image %s is ready", sys.ID)
		return nil
	}
	_, err := m.importImage(ctx, t, ImportOptions{URL: sys.URL, Name: sys.ID, OS: "linux", Sums: sys.Sums,
		Description: fmt.Sprintf("%s %s, the distribution's cloud image (OS catalog)", sys.Name, sys.Version)})
	return err
}

// freeName is image-1, image-2, ...: the first no VM has.
func (m *Manager) freeName(image string) string {
	used := map[string]bool{}
	for _, vm := range m.List() {
		used[vm.Name] = true
	}
	for i := 1; ; i++ {
		if n := image + "-" + strconv.Itoa(i); !used[n] {
			return n
		}
	}
}

// freeHostPort picks the first host port from start on that no VM forwards
// and, where this process sees the host's ports, nothing listens on. It is
// held until release, when a VM has it.
func (m *Manager) freeHostPort(start int) (port int, release func()) {
	used := map[int]bool{}
	for _, vm := range m.List() {
		vm.mu.Lock()
		for _, p := range vm.Ports {
			used[p.HostPort] = true
		}
		vm.mu.Unlock()
	}
	for port = start; port < 65535; port++ {
		if used[port] {
			continue
		}
		if _, held := m.ports.LoadOrStore(port, true); held {
			continue
		}
		if m.cfg.Native != nil {
			ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				m.ports.Delete(port)
				continue
			}
			ln.Close()
		}
		break
	}
	return port, func() { m.ports.Delete(port) }
}

func (t *TaskRun) setStep(s string) {
	t.mu.Lock()
	t.Step = s
	t.mu.Unlock()
}

// SetVM names the VM a task made or works on.
func (t *TaskRun) SetVM(id string) {
	t.mu.Lock()
	t.VM = id
	t.mu.Unlock()
}

// ------------------------------------------------------------- checksums

// fetchSum reads a file's digest from a checksum file at url: lines of
// "digest  name" (sha256sum) or "SHA256 (name) = digest" (BSD), SHA-256 or
// SHA-512 by the digest's length.
func fetchSum(ctx context.Context, url, name string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if s := findSum(b, name); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("%s has no checksum of %s", url, name)
}

func findSum(sums []byte, name string) string {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		sum, file := "", ""
		if a, b, ok := strings.Cut(l, ") = "); ok {
			_, file, _ = strings.Cut(a, "(")
			sum = b
		} else if f := strings.Fields(l); len(f) == 2 {
			sum, file = f[0], strings.TrimPrefix(f[1], "*")
		}
		sum = strings.ToLower(strings.TrimSpace(sum))
		if _, err := hex.DecodeString(sum); err == nil && file == name && newHash(sum) != nil {
			return sum
		}
	}
	return ""
}

// newHash is the hash a hex digest is of.
func newHash(sum string) hash.Hash {
	switch len(sum) {
	case 2 * sha256.Size:
		return sha256.New()
	case 2 * sha512.Size:
		return sha512.New()
	}
	return nil
}

func urlFile(u string) string { return path.Base(strings.SplitN(u, "?", 2)[0]) }
