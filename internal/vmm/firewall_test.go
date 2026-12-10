package vmm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFirewallRules(t *testing.T) {
	f := &Firewall{Enabled: true, Rules: []FirewallRule{
		{Dir: "IN", Action: "accept", Proto: "tcp", Port: "22", CIDR: "192.168.1.7", Comment: "ssh from my box"},
		{Dir: "in", Action: "accept", Proto: "tcp", Port: "8000:8100"},
		{Dir: "out", Action: "reject", Proto: "tcp", Port: "25"},
		{Dir: "out", Action: "drop", CIDR: "2001:db8::/32"},
		{Dir: "in", Action: "accept", Proto: "icmp"},
	}}
	if err := f.normalize(); err != nil {
		t.Fatal(err)
	}
	if f.In != "drop" || f.Out != "accept" || f.Rules[0].CIDR != "192.168.1.7/32" || f.Rules[1].Port != "8000-8100" {
		t.Fatalf("normalized: %+v", f)
	}
	v4 := f.rules(false)
	for _, want := range []string{
		"-A QFA_FW_IN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
		`-A QFA_FW_IN -s 192.168.1.7/32 -p tcp --dport 22 -m comment --comment "ssh from my box" -j RETURN`,
		"-A QFA_FW_IN -p tcp --dport 8000:8100 -j RETURN",
		"-A QFA_FW_OUT -p tcp --dport 25 -j REJECT --reject-with tcp-reset",
		"-A QFA_FW_IN -p icmp -j RETURN",
		"-A QFA_FW_IN -j DROP\nCOMMIT\n",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("v4 lacks %q:\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "2001:db8") || strings.Contains(v4, "QFA_FW_OUT -j REJECT") {
		t.Errorf("v4:\n%s", v4)
	}
	v6 := f.rules(true)
	if !strings.Contains(v6, "-A QFA_FW_OUT -d 2001:db8::/32 -j DROP") || strings.Contains(v6, "192.168") || !strings.Contains(v6, "-p ipv6-icmp -j RETURN") {
		t.Errorf("v6:\n%s", v6)
	}
	off := (&Firewall{}).rules(false)
	if off != "*filter\n:QFA_FW_IN - [0:0]\n:QFA_FW_OUT - [0:0]\n-F QFA_FW_IN\n-F QFA_FW_OUT\nCOMMIT\n" {
		t.Errorf("off:\n%s", off)
	}
	for _, bad := range []FirewallRule{
		{Dir: "up", Action: "accept"},
		{Dir: "in", Action: "allow"},
		{Dir: "in", Action: "accept", Port: "22"},
		{Dir: "in", Action: "accept", Proto: "tcp", Port: "70000"},
		{Dir: "in", Action: "accept", CIDR: "10.0.0.0/40"},
	} {
		if err := (&Firewall{Rules: []FirewallRule{bad}}).normalize(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestPorts(t *testing.T) {
	ps := []PortMap{{HostPort: 8080, GuestPort: 80}, {HostPort: 2222, GuestPort: 22, Bind: "0.0.0.0"}, {HostPort: 5353, Proto: "UDP"}}
	if err := normalizePorts(ps); err != nil {
		t.Fatal(err)
	}
	if ps[0].HostPort != 2222 || ps[1].Proto != "udp" || ps[1].GuestPort != 5353 || ps[2].Bind != "127.0.0.1" {
		t.Fatalf("%+v", ps)
	}
	exposed, bind := portBindings(ps)
	if _, ok := exposed["80/tcp"]; !ok || bind["22/tcp"][0].HostPort != "2222" || bind["22/tcp"][0].HostIP != "0.0.0.0" || len(bind) != 3 {
		t.Fatalf("%v %v", exposed, bind)
	}
	if !portsClash(PortMap{HostPort: 2222, Proto: "tcp", Bind: "127.0.0.1"}, ps[0]) || portsClash(PortMap{HostPort: 8080, Proto: "udp", Bind: "127.0.0.1"}, ps[2]) {
		t.Error("clash")
	}
	for _, bad := range [][]PortMap{
		{{HostPort: 80, GuestPort: 80}, {HostPort: 81, GuestPort: 80}},
		{{HostPort: 80}, {HostPort: 80, GuestPort: 81}},
		{{HostPort: 0}},
		{{HostPort: 80, Bind: "localhost"}},
		{{HostPort: 80, Proto: "sctp"}},
	} {
		if err := normalizePorts(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestCloudInitSeed(t *testing.T) {
	c := &CloudInit{User: "dev", Password: "s3cr3t: \"x\"", SSHKeys: []string{" ssh-ed25519 AAAAC3 me@box ", ""}, Packages: []string{"build-essential"}, RunCmd: []string{"echo hi > /tmp/x"}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	ud, md := c.seedFiles("abcd0123", "My VM_1")
	if !strings.HasPrefix(ud, "#cloud-config\n") || !strings.Contains(md, "local-hostname: My-VM-1\n") || !strings.HasPrefix(md, "instance-id: qfa-abcd0123-") {
		t.Fatalf("%s\n%s", ud, md)
	}
	var cfg struct {
		Users []json.RawMessage `json:"users"`
		Pkgs  []string          `json:"packages"`
		Run   []string          `json:"runcmd"`
		PwAu  bool              `json:"ssh_pwauth"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(ud, "#cloud-config\n")), &cfg); err != nil {
		t.Fatal(err)
	}
	var u map[string]any
	_ = json.Unmarshal(cfg.Users[1], &u)
	if u["name"] != "dev" || u["passwd"] != sha512CryptSalt(`s3cr3t: "x"`, strings.Split(u["passwd"].(string), "$")[2]) || len(u["ssh_authorized_keys"].([]any)) != 1 || !cfg.PwAu {
		t.Fatalf("user: %v", u)
	}
	if cfg.Pkgs[len(cfg.Pkgs)-1] != "qemu-guest-agent" || !strings.Contains(cfg.Run[0], "qemu-guest-agent") || cfg.Run[1] != "echo hi > /tmp/x" {
		t.Fatalf("%+v", cfg)
	}
	// Another configuration, another instance: cloud-init applies it again.
	c.Packages = nil
	if _, md2 := c.seedFiles("abcd0123", "My VM_1"); md2 == md {
		t.Error("same instance id")
	}
	for _, bad := range []CloudInit{{User: "Root!"}, {Password: "x"}, {User: "a", SSHKeys: []string{"not a key"}}, {Packages: []string{"x; rm -rf /"}}, {User: "a", RunCmd: []string{"a\nb"}}} {
		if err := bad.normalize(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestSHA512Crypt(t *testing.T) {
	// Vectors from Drepper's specification.
	if got := sha512CryptSalt("Hello world!", "saltstring"); got != "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1" {
		t.Fatalf("got %s", got)
	}
	c := &CloudInit{User: "dev", Password: "secret-pw"}
	if err := c.normalize(); err != nil || !strings.HasPrefix(c.Password, "$6$") {
		t.Fatalf("not hashed: %v %q", err, c.Password)
	}
	h := c.Password
	if err := c.normalize(); err != nil || c.Password != h {
		t.Fatal("hash re-hashed")
	}
	if ud, _ := c.seedFiles("x", "vm"); strings.Contains(ud, "secret-pw") || !strings.Contains(ud, `"passwd"`) {
		t.Fatalf("user-data: %s", ud)
	}
}
