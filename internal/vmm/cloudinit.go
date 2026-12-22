package vmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"qfa/internal/events"
)

// cloud-init (Proxmox's Cloud-Init tab) for Linux cloud images: qfa writes
// a NoCloud seed (user-data, meta-data) on an ISO 9660 volume labelled
// "cidata" and attaches it to the VM as a read-only disk; cloud-init in
// the guest creates the user, installs the SSH keys and packages and runs
// the commands on the first boot of each configuration (the instance id
// changes with it). ImportImage makes images of cloud images (qcow2 or
// raw .img) by URL.

// CloudInit configures a VM's first boot.
type CloudInit struct {
	User string `json:"user,omitempty"` // a user to create (sudo without a password)
	// Password: its password (also for the console); none: SSH keys only.
	// Kept as a SHA-512 crypt hash ($6$…), which may also be given.
	Password string   `json:"password,omitempty"`
	SSHKeys  []string `json:"ssh_keys,omitempty"` // its authorized SSH public keys
	Hostname string   `json:"hostname,omitempty"` // default: the VM's name
	Packages []string `json:"packages,omitempty"` // packages to install
	RunCmd   []string `json:"runcmd,omitempty"`   // shell commands to run, in order, as root
	// Agent installs and starts qemu-guest-agent (guest_exec, IPs, clean
	// shutdown): on unless false.
	Agent *bool `json:"agent,omitempty"`
	// UserData replaces everything above with this user-data (a
	// #cloud-config document or a script).
	UserData string `json:"user_data,omitempty"`
}

const (
	cloudSeedFile = "cidata.iso" // in the VM's disk directory
	cloudSeedID   = "qfaci"
)

var (
	ciUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	ciHostRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	ciPkgRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:=~_-]{0,100}$`)
)

func (c *CloudInit) agent() bool { return c.Agent == nil || *c.Agent }

// normalize checks a cloud-init configuration.
func (c *CloudInit) normalize() error {
	c.User = strings.TrimSpace(c.User)
	c.Hostname = strings.TrimSpace(c.Hostname)
	switch {
	case c.User != "" && !ciUserRe.MatchString(c.User):
		return fmt.Errorf("user %q: lowercase letters, digits, _ and -", c.User)
	case c.User == "" && (c.Password != "" || len(c.SSHKeys) > 0) && c.UserData == "":
		return errors.New("a password or SSH keys need a user")
	case c.Hostname != "" && !ciHostRe.MatchString(c.Hostname):
		return fmt.Errorf("hostname %q: letters, digits and -", c.Hostname)
	case len(c.Password) > 128 || strings.ContainsAny(c.Password, "\n\r"):
		return errors.New("password: one line, up to 128 characters")
	case len(c.SSHKeys) > 32 || len(c.Packages) > 100 || len(c.RunCmd) > 100:
		return errors.New("too many keys, packages or commands")
	case len(c.UserData) > 64<<10:
		return errors.New("user_data: up to 64 KiB")
	}
	if c.Password != "" && !isCryptHash(c.Password) {
		c.Password = sha512Crypt(c.Password)
	}
	keys := c.SSHKeys[:0]
	for _, k := range c.SSHKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.ContainsAny(k, "\n\r") || !strings.HasPrefix(k, "ssh-") && !strings.HasPrefix(k, "ecdsa-") && !strings.HasPrefix(k, "sk-") {
			return fmt.Errorf("SSH key %.20q…: one public key per entry (ssh-ed25519 AAAA…)", k)
		}
		keys = append(keys, k)
	}
	c.SSHKeys = keys
	for _, p := range c.Packages {
		if !ciPkgRe.MatchString(p) {
			return fmt.Errorf("package %q", p)
		}
	}
	for _, r := range c.RunCmd {
		if strings.ContainsAny(r, "\n\r") || len(r) > 4096 {
			return errors.New("runcmd: one line per command, up to 4 KiB")
		}
	}
	return nil
}

// seedFiles renders the NoCloud seed's user-data and meta-data.
func (c *CloudInit) seedFiles(id, name string) (userData, metaData string) {
	host := c.Hostname
	if host == "" {
		host = strings.Trim(regexp.MustCompile(`[^a-zA-Z0-9-]+`).ReplaceAllString(name, "-"), "-")
		if len(host) > 63 {
			host = strings.Trim(host[:63], "-")
		}
		if host == "" {
			host = "qfa-" + id
		}
	}
	if c.UserData != "" {
		userData = c.UserData
		if !strings.HasSuffix(userData, "\n") {
			userData += "\n"
		}
	} else {
		// JSON is YAML: no YAML quoting to get wrong.
		cfg := map[string]any{"hostname": host, "manage_etc_hosts": true}
		if c.User != "" {
			u := map[string]any{"name": c.User, "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash", "lock_passwd": c.Password == ""}
			if c.Password != "" {
				if isCryptHash(c.Password) {
					u["passwd"] = c.Password
				} else {
					u["plain_text_passwd"] = c.Password // configured before qfa hashed passwords
				}
			}
			if len(c.SSHKeys) > 0 {
				u["ssh_authorized_keys"] = c.SSHKeys
			}
			cfg["users"] = []any{"default", u}
			cfg["ssh_pwauth"] = c.Password != ""
		}
		pkgs := append([]string(nil), c.Packages...)
		cmds := append([]string(nil), c.RunCmd...)
		if c.agent() {
			pkgs = append(pkgs, "qemu-guest-agent")
			cmds = append([]string{"systemctl enable --now qemu-guest-agent || rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start || true"}, cmds...)
		}
		if len(pkgs) > 0 {
			cfg["packages"], cfg["package_update"] = pkgs, true
		}
		if len(cmds) > 0 {
			cfg["runcmd"] = cmds
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		userData = "#cloud-config\n" + string(b) + "\n"
	}
	sum := sha256.Sum256([]byte(userData + host))
	metaData = fmt.Sprintf("instance-id: qfa-%s-%s\nlocal-hostname: %s\n", id, hex.EncodeToString(sum[:4]), host)
	return userData, metaData
}

// writeSeed makes the VM's cloud-init seed volume (nil: removes it).
func writeSeed(ctx context.Context, dir, id, name string, c *CloudInit) error {
	iso := filepath.Join(dir, "disk", cloudSeedFile)
	if c == nil {
		if err := os.Remove(iso); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	src, err := os.MkdirTemp(filepath.Join(dir, "run"), ".cidata-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(src)
	ud, md := c.seedFiles(id, name)
	if err := os.WriteFile(filepath.Join(src, "user-data"), []byte(ud), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(src, "meta-data"), []byte(md), 0o644); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "disk", ".cidata.tmp.iso") // hdiutil insists on .iso
	if err := makeISO(ctx, tmp, "cidata", src); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, iso)
}

// seedArgs attaches the seed: a read-only virtio disk (cloud-init finds it
// by its label).
func seedArgs() []string {
	return []string{"-drive", "if=none,id=" + cloudSeedID + ",format=raw,readonly=on,file=/storage/" + cloudSeedFile,
		"-device", "virtio-blk-pci,drive=" + cloudSeedID + ",id=" + cloudSeedID + "dev"}
}

func validateCloudInit(c *CloudInit, img *Image, stealth bool) error {
	if c == nil {
		return nil
	}
	switch {
	case img != nil && img.OS != "linux":
		return errors.New("cloud-init is for Linux images")
	case stealth:
		return errors.New("cloud-init's seed is a virtio disk: not on a stealth VM")
	}
	return c.normalize()
}

// SetCloudInit replaces (nil: removes) a stopped VM's cloud-init
// configuration; the guest applies it at its next boot.
func (m *Manager) SetCloudInit(ctx context.Context, id string, c *CloudInit) (*VM, error) {
	vm, release, err := m.stoppedVM(ctx, id, "cloud-init")
	if err != nil {
		return nil, err
	}
	defer release()
	img, err := m.vmImage(ctx, vm.Meta)
	if err != nil {
		return nil, err
	}
	if err := validateCloudInit(c, img, vm.Stealth); err != nil {
		return nil, err
	}
	if err := m.rebuild(ctx, vm, func(o *CreateOptions) { o.CloudInit = c }); err != nil {
		return nil, err
	}
	detail := "cloud-init removed"
	if c != nil {
		detail = "cloud-init configured: applied at the next boot"
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "cloud-init", Source: "qfa", Detail: detail})
	return vm, nil
}

// ImportOptions describe an image made from a disk image by URL.
type ImportOptions struct {
	URL         string
	Name        string
	OS          string // linux (default) or windows
	Description string
	// Sums: URL of a checksum file (sha256sum's or BSD's format) the
	// download must match.
	Sums string
}

var importNameRe = regexp.MustCompile(`[^a-z0-9._-]+`)

// ImportImage starts a task downloading a disk image (a cloud image:
// qcow2, raw .img, also compressed qcow2) and making a base image of it.
func (m *Manager) ImportImage(ctx context.Context, o ImportOptions) (*Task, error) {
	if !strings.HasPrefix(o.URL, "https://") && !strings.HasPrefix(o.URL, "http://") {
		return nil, errors.New("url must be http(s)")
	}
	if o.Name == "" {
		base := strings.ToLower(filepath.Base(strings.SplitN(o.URL, "?", 2)[0]))
		for _, ext := range []string{".xz", ".qcow2", ".img", ".raw"} {
			base = strings.TrimSuffix(base, ext)
		}
		o.Name = strings.Trim(importNameRe.ReplaceAllString(base, "-"), "-.")
	}
	if !imageNameRe.MatchString(o.Name) {
		return nil, fmt.Errorf("invalid image name %q", o.Name)
	}
	if o.OS == "" {
		o.OS = "linux"
	}
	if o.OS != "linux" && o.OS != "windows" {
		return nil, errors.New("os: linux or windows")
	}
	if _, err := os.Stat(m.imagePath(o.Name, ".qcow2")); err == nil {
		return nil, fmt.Errorf("image %q already exists", o.Name)
	}
	return m.StartTask(ctx, "image_import", "", "Import of image "+o.Name, func(ctx context.Context, t *TaskRun) (any, error) {
		return m.importImage(ctx, t, o)
	}), nil
}

type progressReader struct {
	r     io.Reader
	n     int64
	total int64
	t     *TaskRun
	last  time.Time
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if p.total > 0 && time.Since(p.last) > 500*time.Millisecond {
		p.t.SetProgress(0.8 * float64(p.n) / float64(p.total))
		p.last = time.Now()
	}
	return n, err
}

func (m *Manager) importImage(ctx context.Context, t *TaskRun, o ImportOptions) (*Image, error) {
	dir := filepath.Join(m.cfg.Root, "images")
	dl := filepath.Join(dir, "."+o.Name+".download")
	tmp := filepath.Join(dir, "."+o.Name+".qcow2.tmp")
	defer os.Remove(dl)
	defer os.Remove(tmp)
	want := ""
	if o.Sums != "" {
		var err error
		if want, err = fetchSum(ctx, o.Sums, urlFile(o.URL)); err != nil {
			return nil, fmt.Errorf("checksum: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", o.URL, resp.Status)
	}
	if resp.ContentLength > 0 {
		if err := m.checkDisk(resp.ContentLength*3, "the image import"); err != nil {
			return nil, err
		}
	}
	t.Logf("downloading %s (%s)", o.URL, fmtSize(max(resp.ContentLength, 0)))
	f, err := os.Create(dl)
	if err != nil {
		return nil, err
	}
	var body io.Reader = &progressReader{r: resp.Body, total: resp.ContentLength, t: t}
	h := newHash(want)
	if h != nil {
		body = io.TeeReader(body, h)
	}
	_, err = io.Copy(f, body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if h != nil {
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return nil, fmt.Errorf("the download does not match its checksum in %s (got %s, want %s): try again", o.Sums, got, want)
		}
		t.Logf("checksum verified")
	}
	src := dl
	if strings.HasSuffix(strings.ToLower(strings.SplitN(o.URL, "?", 2)[0]), ".xz") {
		t.Logf("decompressing")
		if out, err := exec.CommandContext(ctx, "xz", "-d", "-T0", "-S", ".download", dl).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("xz: %v: %s", err, out)
		}
		src = strings.TrimSuffix(dl, ".download")
		defer os.Remove(src)
	}
	var info struct {
		Format string `json:"format"`
	}
	out, err := exec.CommandContext(ctx, "qemu-img", "info", "--output=json", src).Output()
	if err != nil || json.Unmarshal(out, &info) != nil {
		return nil, fmt.Errorf("not a disk image (qemu-img info: %v)", err)
	}
	if info.Format != "qcow2" && info.Format != "raw" && info.Format != "vmdk" && info.Format != "vpc" && info.Format != "vhdx" {
		return nil, fmt.Errorf("disk image format %q: qcow2, raw, vmdk, vhd or vhdx", info.Format)
	}
	t.Logf("converting from %s", info.Format)
	if err := qemuImg(ctx, t, 0.8, 1, "convert", "-p", "-f", info.Format, "-O", "qcow2", src, tmp); err != nil {
		return nil, err
	}
	desc := o.Description
	if desc == "" {
		desc = "Imported from " + o.URL
	}
	meta := Image{Name: o.Name, OS: o.OS, Description: desc, File: o.Name + ".qcow2", CloudInit: o.OS == "linux", Owner: ownerOf(ctx)}
	b, _ := json.MarshalIndent(meta, "", "  ")
	m.imgMu.Lock()
	defer m.imgMu.Unlock()
	if _, err := os.Stat(m.imagePath(o.Name, ".qcow2")); err == nil {
		return nil, fmt.Errorf("image %q already exists", o.Name)
	}
	if err := os.WriteFile(m.imagePath(o.Name, ".json"), append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	_ = os.Chmod(tmp, 0o644)
	if err := os.Rename(tmp, m.imagePath(o.Name, ".qcow2")); err != nil {
		return nil, err
	}
	t.Logf("image %s ready", o.Name)
	return m.image(ctx, o.Name)
}
