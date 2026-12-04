package vmm

import "strings"

// Networks a guest on network "isolated" cannot reach: the host (Docker's
// bridges are private addresses), the LAN and other private, link-local,
// CGNAT, multicast and reserved ranges. Only DNS to the container's
// resolvers is let through to them.
var isolatedBlockV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
}

var isolatedBlockV6 = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "::ffff:0:0/96"}

// isolatedScript runs as root in the VM container before qemux's
// entrypoint: it filters what leaves through the container's own interface
// (OUTPUT: passt/slirp user-mode networking and dnsmasq; FORWARD: the
// guest's NATed tap traffic). The guest-facing bridge stays untouched, so
// DHCP and DNS from qemux's dnsmasq still work. It fails closed: if the
// rules cannot be installed the container exits and vm_create fails.
// Refused connections get an "administratively prohibited" ICMP error, which
// the guest reports as "No route to host" at once, unlike a closed port.
func isolatedScript() string {
	var b strings.Builder
	b.WriteString(`set -eu
dev=$(ip -4 route show default | awk '{print $5; exit}')
[ -n "$dev" ] || { echo "qfa isolated network: no default route" >&2; exit 70; }
gw=$(ip -4 route show default | awk '{print $3; exit}')
setup() { # $1: iptables or ip6tables, $2: blocked ranges, $3: resolvers, $4: reject type
  t=$1
  $t -N QFA_ISOLATE 2>/dev/null || $t -F QFA_ISOLATE
  $t -A QFA_ISOLATE -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  for ns in $3; do
    $t -A QFA_ISOLATE -d "$ns" -p udp --dport 53 -j RETURN
    $t -A QFA_ISOLATE -d "$ns" -p tcp --dport 53 -j RETURN
  done
  for net in $2; do
    $t -A QFA_ISOLATE -d "$net" -j REJECT --reject-with "$4"
  done
  for chain in OUTPUT FORWARD; do
    $t -D "$chain" -o "$dev" -j QFA_ISOLATE 2>/dev/null || true
    $t -I "$chain" 1 -o "$dev" -j QFA_ISOLATE
  done
}
ns4=$(awk '$1=="nameserver" && $2 !~ /:/ {print $2}' /etc/resolv.conf)
ns6=$(awk '$1=="nameserver" && $2 ~ /:/ {print $2}' /etc/resolv.conf)
setup iptables "`)
	b.WriteString(strings.Join(isolatedBlockV4, " "))
	b.WriteString(` $gw" "$ns4" icmp-admin-prohibited
if ip -6 route show default 2>/dev/null | grep -q .; then
  setup ip6tables "`)
	b.WriteString(strings.Join(isolatedBlockV6, " "))
	b.WriteString(`" "$ns6" icmp6-adm-prohibited
fi
echo "qfa isolated network: guest traffic on $dev limited to the internet"
exec /run/entry.sh
`)
	return b.String()
}

// isolatedEntrypoint replaces the VM image's entrypoint (tini + qemux's
// /run/entry.sh) with the firewall setup followed by it.
func isolatedEntrypoint() []string {
	return []string{"/usr/bin/tini", "-s", "--", "/bin/bash", "-c", isolatedScript()}
}
