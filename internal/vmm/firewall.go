package vmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/events"
)

// A VM's network from the host, as Proxmox's firewall and port forwards:
//   - Ports publishes guest ports on the host (Docker publishes the VM
//     container's port; qemux forwards every port of the container to the
//     guest). Changing them makes the container again: the VM is stopped.
//   - Firewall filters what reaches the guest (in) and what it sends (out),
//     with iptables in the VM container (netScript's QFA_FW_IN and
//     QFA_FW_OUT chains). Changes apply at once, also to a running VM.

// PortMap publishes a guest port on the host.
type PortMap struct {
	HostPort  int    `json:"host_port"`
	GuestPort int    `json:"guest_port,omitempty"`
	Proto     string `json:"proto,omitempty"`   // tcp (default) or udp
	Bind      string `json:"bind,omitempty"`    // the host address: 127.0.0.1 (default), 0.0.0.0 (every interface) or one of the host's
	Comment   string `json:"comment,omitempty"` // what it is for
}

// FirewallRule lets in or out (accept), or blocks (drop, reject), the
// traffic it matches; the first matching rule decides.
type FirewallRule struct {
	Dir     string `json:"dir"`             // in (to the guest) or out (from the guest)
	Action  string `json:"action"`          // accept, drop or reject
	Proto   string `json:"proto,omitempty"` // tcp, udp, icmp or "" (any)
	Port    string `json:"port,omitempty"`  // tcp, udp: the guest's port (in) or the remote one (out): 80 or 8000-8100
	CIDR    string `json:"cidr,omitempty"`  // the remote address or network: 203.0.113.0/24, 2001:db8::/32
	Comment string `json:"comment,omitempty"`
}

// Firewall is a VM's firewall. Off, nothing is filtered.
type Firewall struct {
	Enabled bool `json:"enabled"`
	// In and Out: what happens to traffic no rule matches: accept or drop.
	// Replies to allowed traffic always pass.
	In    string         `json:"in,omitempty"`
	Out   string         `json:"out,omitempty"`
	Rules []FirewallRule `json:"rules,omitempty"`
}

// FirewallState is a firewall with what the VM container reports.
type FirewallState struct {
	Firewall
	// Applied: the container runs these rules; Error: why not.
	Applied bool   `json:"applied"`
	Error   string `json:"error,omitempty"`
	Note    string `json:"note,omitempty"`
}

const (
	firewallFile = "firewall" // run/firewall.v4, .v6, .status
	maxRules     = 100
	maxPorts     = 32
)

var portRangeRe = regexp.MustCompile(`^(\d{1,5})(?:[-:](\d{1,5}))?$`)

func parsePortRange(s string) (lo, hi int, err error) {
	m := portRangeRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, fmt.Errorf("port %q: a number or a range such as 8000-8100", s)
	}
	lo, _ = strconv.Atoi(m[1])
	hi = lo
	if m[2] != "" {
		hi, _ = strconv.Atoi(m[2])
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("port %q: 1 to 65535", s)
	}
	return lo, hi, nil
}

// normalize checks a firewall and fills its defaults.
func (f *Firewall) normalize() error {
	if f.In == "" {
		f.In = "drop"
	}
	if f.Out == "" {
		f.Out = "accept"
	}
	for _, p := range []string{f.In, f.Out} {
		if p != "accept" && p != "drop" {
			return fmt.Errorf("policy %q: accept or drop", p)
		}
	}
	if len(f.Rules) > maxRules {
		return fmt.Errorf("at most %d rules", maxRules)
	}
	if f.Rules == nil {
		f.Rules = []FirewallRule{}
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		bad := func(format string, a ...any) error {
			return fmt.Errorf("rule %d: %s", i+1, fmt.Sprintf(format, a...))
		}
		r.Dir, r.Action, r.Proto = strings.ToLower(r.Dir), strings.ToLower(r.Action), strings.ToLower(r.Proto)
		if r.Proto == "any" || r.Proto == "all" {
			r.Proto = ""
		}
		switch {
		case r.Dir != "in" && r.Dir != "out":
			return bad("dir %q: in or out", r.Dir)
		case r.Action != "accept" && r.Action != "drop" && r.Action != "reject":
			return bad("action %q: accept, drop or reject", r.Action)
		case r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "icmp":
			return bad("proto %q: tcp, udp, icmp or any", r.Proto)
		case r.Port != "" && r.Proto != "tcp" && r.Proto != "udp":
			return bad("a port needs proto tcp or udp")
		case len(r.Comment) > 200 || strings.ContainsAny(r.Comment, "\n\r"):
			return bad("comment: one line, up to 200 characters")
		}
		if r.Port != "" {
			lo, hi, err := parsePortRange(r.Port)
			if err != nil {
				return bad("%v", err)
			}
			r.Port = strconv.Itoa(lo)
			if hi != lo {
				r.Port += "-" + strconv.Itoa(hi)
			}
		}
		if r.CIDR != "" {
			p, err := netip.ParsePrefix(r.CIDR)
			if err != nil {
				a, err2 := netip.ParseAddr(r.CIDR)
				if err2 != nil {
					return bad("cidr %q: an address or network such as 203.0.113.0/24", r.CIDR)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			r.CIDR = p.Masked().String()
		}
	}
	return nil
}

// rules renders the firewall as iptables-restore input (v6: ip6tables);
// rules for the other family's networks are left out.
func (f *Firewall) rules(v6 bool) string {
	var b strings.Builder
	b.WriteString("*filter\n:QFA_FW_IN - [0:0]\n:QFA_FW_OUT - [0:0]\n-F QFA_FW_IN\n-F QFA_FW_OUT\n")
	if f == nil || !f.Enabled {
		b.WriteString("COMMIT\n")
		return b.String()
	}
	reject := "icmp-admin-prohibited"
	icmp := "icmp"
	if v6 {
		reject, icmp = "icmp6-adm-prohibited", "ipv6-icmp"
	}
	for _, chain := range []string{"QFA_FW_IN", "QFA_FW_OUT"} {
		fmt.Fprintf(&b, "-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n", chain)
		fmt.Fprintf(&b, "-A %s -m conntrack --ctstate INVALID -j DROP\n", chain)
		if v6 && chain == "QFA_FW_IN" {
			// Neighbor discovery and the like.
			fmt.Fprintf(&b, "-A %s -p ipv6-icmp --icmpv6-type neighbour-solicitation -j RETURN\n", chain)
			fmt.Fprintf(&b, "-A %s -p ipv6-icmp --icmpv6-type neighbour-advertisement -j RETURN\n", chain)
		}
	}
	for _, r := range f.Rules {
		if r.CIDR != "" && strings.Contains(r.CIDR, ":") != v6 {
			continue
		}
		chain, remote := "QFA_FW_IN", "-s"
		if r.Dir == "out" {
			chain, remote = "QFA_FW_OUT", "-d"
		}
		line := "-A " + chain
		if r.CIDR != "" {
			line += " " + remote + " " + r.CIDR
		}
		switch r.Proto {
		case "icmp":
			line += " -p " + icmp
		case "tcp", "udp":
			line += " -p " + r.Proto
			if r.Port != "" {
				line += " --dport " + strings.Replace(r.Port, "-", ":", 1)
			}
		}
		if r.Comment != "" {
			line += " -m comment --comment " + strconv.Quote(r.Comment)
		}
		switch r.Action {
		case "accept":
			line += " -j RETURN"
		case "drop":
			line += " -j DROP"
		default:
			if r.Proto == "tcp" {
				line += " -j REJECT --reject-with tcp-reset"
			} else {
				line += " -j REJECT --reject-with " + reject
			}
		}
		b.WriteString(line + "\n")
	}
	if f.In == "drop" {
		b.WriteString("-A QFA_FW_IN -j DROP\n")
	}
	if f.Out == "drop" {
		// The guest learns at once that it is blocked.
		b.WriteString("-A QFA_FW_OUT -j REJECT --reject-with " + reject + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// writeFirewall writes a VM's rules into its run directory, where the
// container's watcher picks them up; it returns the hash the container
// reports once they are applied.
func writeFirewall(dir string, f *Firewall) (string, error) {
	run := filepath.Join(dir, "run")
	v4, v6 := f.rules(false), f.rules(true)
	for _, x := range []struct{ ext, data string }{{".v6", v6}, {".v4", v4}} { // v4 last: the watcher hashes it
		p := filepath.Join(run, firewallFile+x.ext)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, []byte(x.data), 0o644); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, p); err != nil {
			return "", err
		}
	}
	h := sha256.Sum256([]byte(v4))
	return hex.EncodeToString(h[:]), nil
}

// firewallStatus reads what the container reported: the applied rules'
// hash and ok or the error.
func firewallStatus(dir string) (hash, result string) {
	b, err := os.ReadFile(filepath.Join(dir, "run", firewallFile+".status"))
	if err != nil {
		return "", ""
	}
	h, r, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	return h, r
}

// FirewallInfo returns a VM's firewall and whether the container runs it.
func (m *Manager) FirewallInfo(id string) (*FirewallState, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	vm.mu.Lock()
	f := Firewall{In: "drop", Out: "accept", Rules: []FirewallRule{}}
	if vm.Firewall != nil {
		f = *vm.Firewall
		f.Rules = append([]FirewallRule{}, vm.Firewall.Rules...)
	}
	hook, mode := vm.NetHook, vm.Network
	vm.mu.Unlock()
	st := &FirewallState{Firewall: f}
	switch {
	case mode == "none":
		st.Note = "the VM has no network"
	case !vm.running():
		st.Note = "applied when the VM starts"
	case !hook:
		st.Note = "the VM's container predates the firewall: saving it makes the container again (a running VM restarts)"
	default:
		want := (&f).rules(false)
		sum := sha256.Sum256([]byte(want))
		h, r := firewallStatus(vm.dir)
		switch {
		case h != hex.EncodeToString(sum[:]):
			st.Note = "being applied"
		case r == "ok":
			st.Applied = true
		default:
			st.Error = strings.TrimPrefix(r, "error: ")
		}
	}
	return st, nil
}

// SetFirewall replaces a VM's firewall; a running VM's container applies
// it at once (SetFirewall waits for that).
func (m *Manager) SetFirewall(ctx context.Context, id string, f Firewall) (*FirewallState, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if err := f.normalize(); err != nil {
		return nil, err
	}
	if vm.Network == "none" {
		return nil, errors.New("the VM has no network (vm_reconfigure network=nat or isolated)")
	}
	if vm.RR != "" {
		return nil, fmt.Errorf("a %s VM cannot be changed", vm.RR)
	}
	if m.cfg.Native != nil {
		return nil, errors.New("the VM firewall is not available on this host: it runs in the VM container, and VMs here are native QEMU processes")
	}
	if !vm.NetHook {
		// An older container: make it again, with the firewall hook. A
		// running VM is shut down (ACPI) for that and started again.
		restart := vm.running()
		if restart {
			vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "firewall", Source: "qfa", Detail: "the container predates the firewall: shutting the VM down to make it again"})
			if err := m.Stop(ctx, id, false); err != nil {
				return nil, fmt.Errorf("shut the VM down for its new container: %w", err)
			}
		}
		v, release, err := m.stoppedVM(ctx, id, "the firewall")
		if err != nil {
			return nil, err
		}
		err = m.rebuild(ctx, v, func(o *CreateOptions) { o.Firewall = &f })
		release()
		if err != nil {
			return nil, err
		}
		if restart {
			if err := m.Start(ctx, id); err != nil {
				return nil, fmt.Errorf("firewall set, but the VM did not start again: %w", err)
			}
		}
	} else {
		vm.mu.Lock()
		vm.Firewall = &f
		vm.mu.Unlock()
		if err := vm.saveMeta(); err != nil {
			return nil, err
		}
		h, err := writeFirewall(vm.dir, &f)
		if err != nil {
			return nil, err
		}
		if vm.running() {
			// The watcher looks every 2 s.
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if got, r := firewallStatus(vm.dir); got == h {
					if r != "ok" {
						return nil, fmt.Errorf("the container refused the rules: %s", strings.TrimPrefix(r, "error: "))
					}
					break
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(300 * time.Millisecond):
				}
			}
		}
	}
	state := "off"
	if f.Enabled {
		state = fmt.Sprintf("on: in %s, out %s, %d rules", f.In, f.Out, len(f.Rules))
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "firewall", Source: "qfa", Detail: "firewall " + state})
	return m.FirewallInfo(id)
}

// normalizePorts checks port forwards and fills their defaults.
func normalizePorts(ports []PortMap) error {
	if len(ports) > maxPorts {
		return fmt.Errorf("at most %d forwarded ports", maxPorts)
	}
	seen := map[string]bool{}
	for i := range ports {
		p := &ports[i]
		p.Proto = strings.ToLower(p.Proto)
		if p.Proto == "" {
			p.Proto = "tcp"
		}
		if p.Bind == "" {
			p.Bind = "127.0.0.1"
		}
		if p.GuestPort == 0 {
			p.GuestPort = p.HostPort
		}
		switch {
		case p.Proto != "tcp" && p.Proto != "udp":
			return fmt.Errorf("port %d: proto tcp or udp", p.HostPort)
		case p.HostPort < 1 || p.HostPort > 65535 || p.GuestPort < 1 || p.GuestPort > 65535:
			return fmt.Errorf("ports are 1 to 65535")
		case len(p.Comment) > 200:
			return errors.New("comments are up to 200 characters")
		}
		a, err := netip.ParseAddr(p.Bind)
		if err != nil {
			return fmt.Errorf("bind %q: an address of the host (127.0.0.1, 0.0.0.0, …)", p.Bind)
		}
		p.Bind = a.String()
		// One guest port of the container: Docker publishes container
		// ports, and the container forwards each to the same guest port.
		if k := fmt.Sprintf("guest %d/%s", p.GuestPort, p.Proto); seen[k] {
			return fmt.Errorf("guest port %d/%s is forwarded twice", p.GuestPort, p.Proto)
		} else {
			seen[k] = true
		}
		if k := fmt.Sprintf("host %d/%s", p.HostPort, p.Proto); seen[k] {
			return fmt.Errorf("host port %d/%s is used twice", p.HostPort, p.Proto)
		} else {
			seen[k] = true
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].HostPort < ports[j].HostPort })
	return nil
}

func portsClash(a, b PortMap) bool {
	return a.HostPort == b.HostPort && a.Proto == b.Proto &&
		(a.Bind == b.Bind || a.Bind == "0.0.0.0" || b.Bind == "0.0.0.0" || a.Bind == "::" || b.Bind == "::")
}

// portBindings: a VM container's published ports.
func portBindings(ports []PortMap) (map[string]struct{}, map[string][]dockerapi.PortBinding) {
	if len(ports) == 0 {
		return nil, nil
	}
	exposed, bind := map[string]struct{}{}, map[string][]dockerapi.PortBinding{}
	for _, p := range ports {
		k := fmt.Sprintf("%d/%s", p.GuestPort, p.Proto)
		exposed[k] = struct{}{}
		bind[k] = append(bind[k], dockerapi.PortBinding{HostIP: p.Bind, HostPort: strconv.Itoa(p.HostPort)})
	}
	return exposed, bind
}

// SetPorts replaces a stopped VM's forwarded ports (its container is made
// again).
func (m *Manager) SetPorts(ctx context.Context, id string, ports []PortMap) (*VM, error) {
	if ports == nil {
		ports = []PortMap{}
	}
	if err := normalizePorts(ports); err != nil {
		return nil, err
	}
	vm, release, err := m.stoppedVM(ctx, id, "the forwarded ports")
	if err != nil {
		return nil, err
	}
	defer release()
	if vm.Network == "none" && len(ports) > 0 {
		return nil, errors.New("the VM has no network (vm_reconfigure network=nat or isolated)")
	}
	if err := m.portsFree(vm.ID, ports); err != nil {
		return nil, err
	}
	if err := m.rebuild(ctx, vm, func(o *CreateOptions) { o.Ports = ports }); err != nil {
		return nil, err
	}
	var list []string
	for _, p := range ports {
		list = append(list, fmt.Sprintf("%s:%d->%d/%s", p.Bind, p.HostPort, p.GuestPort, p.Proto))
	}
	detail := "no forwarded ports"
	if len(list) > 0 {
		detail = "forwarded ports " + strings.Join(list, ", ")
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "ports", Source: "qfa", Detail: detail})
	return vm, nil
}

// portsFree checks that no other VM forwards one of these host ports.
func (m *Manager) portsFree(id string, ports []PortMap) error {
	for _, o := range m.List() {
		if o.ID == id {
			continue
		}
		o.mu.Lock()
		theirs := append([]PortMap(nil), o.Ports...)
		o.mu.Unlock()
		for _, a := range ports {
			for _, b := range theirs {
				if portsClash(a, b) {
					return fmt.Errorf("host port %s:%d/%s is VM %s's (%s)", b.Bind, b.HostPort, b.Proto, o.ID, firstNonEmpty(o.Name, o.ID))
				}
			}
		}
	}
	return nil
}

// ContainerIP is a running VM container's address on its Docker network.
func (m *Manager) ContainerIP(ctx context.Context, id string) (state, ip string) {
	vm, err := m.Get(id)
	if err != nil {
		return "", ""
	}
	st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
	if err != nil {
		return "missing", ""
	}
	if st.Running {
		ip = st.IP
	}
	return st.Status, ip
}
