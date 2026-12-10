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

// netScript runs as root in a VM container with a network, before qemux's
// entrypoint.
//
// On network "isolated" it filters what leaves through the container's own
// interface (OUTPUT: passt/slirp user-mode networking and dnsmasq; FORWARD:
// the guest's NATed tap traffic). The guest-facing bridge stays untouched, so
// DHCP and DNS from qemux's dnsmasq still work. Refused connections get an
// "administratively prohibited" ICMP error, which the guest reports as "No
// route to host" at once, unlike a closed port.
//
// On every network it hooks the VM's firewall (firewall.go) into FORWARD:
// QFA_FW_IN for what comes in through the container's interface (published
// ports, other containers), QFA_FW_OUT for what the guest sends out. The
// rules are iptables-restore files in the run directory, applied before
// QEMU starts and again whenever qfa changes them (a watcher), with the
// outcome in firewall.status.
//
// It fails closed: if the rules cannot be installed the container exits and
// the VM does not start.
func netScript(isolated bool) string {
	var b strings.Builder
	b.WriteString(`set -eu
dev=$(ip -4 route show default | awk '{print $5; exit}')
[ -n "$dev" ] || { echo "qfa network: no default route" >&2; exit 70; }
gw=$(ip -4 route show default | awk '{print $3; exit}')
v6=N
ip -6 route show default 2>/dev/null | grep -q . && v6=Y
`)
	if isolated {
		b.WriteString(`setup() { # $1: iptables or ip6tables, $2: blocked ranges, $3: resolvers, $4: reject type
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
if [ $v6 = Y ]; then
  setup ip6tables "`)
		b.WriteString(strings.Join(isolatedBlockV6, " "))
		b.WriteString(`" "$ns6" icmp6-adm-prohibited
fi
echo "qfa isolated network: guest traffic on $dev limited to the internet"
`)
	}
	b.WriteString(`fw=` + runInGuest + `/` + firewallFile + `
hook() { # $1: iptables or ip6tables
  $1 -N QFA_FW_IN 2>/dev/null || true
  $1 -N QFA_FW_OUT 2>/dev/null || true
  $1 -C FORWARD -i "$dev" -j QFA_FW_IN 2>/dev/null || $1 -I FORWARD 1 -i "$dev" -j QFA_FW_IN
  $1 -C FORWARD -o "$dev" -j QFA_FW_OUT 2>/dev/null || $1 -I FORWARD 1 -o "$dev" -j QFA_FW_OUT
}
fw_apply() { # writes "<hash of the v4 rules> ok|error: ..." to the status file
  h=$(sha256sum < "$fw.v4" | cut -c1-64)
  err=$(iptables-restore --noflush < "$fw.v4" 2>&1) || { echo "$h error: $err" > "$fw.status"; return 1; }
  if [ $v6 = Y ] && [ -s "$fw.v6" ]; then
    err=$(ip6tables-restore --noflush < "$fw.v6" 2>&1) || { echo "$h error: $err" > "$fw.status"; return 1; }
  fi
  echo "$h ok" > "$fw.status"
}
hook iptables
[ $v6 = Y ] && hook ip6tables
if [ -s "$fw.v4" ]; then
  fw_apply || { echo "qfa firewall: $(cat "$fw.status")" >&2; exit 70; }
  echo "qfa firewall: rules applied"
fi
( last=$(cat "$fw.status" 2>/dev/null | cut -c1-64)
  while sleep 2; do
    [ -s "$fw.v4" ] || continue
    h=$(sha256sum < "$fw.v4" | cut -c1-64)
    [ "$h" = "$last" ] && continue
    last=$h
    fw_apply && echo "qfa firewall: rules applied" || echo "qfa firewall: $(cat "$fw.status")" >&2
  done ) &
exec /run/entry.sh
`)
	return b.String()
}

// netEntrypoint replaces the VM image's entrypoint (tini + qemux's
// /run/entry.sh) with the network setup followed by it.
func netEntrypoint(isolated bool) []string {
	return []string{"/usr/bin/tini", "-s", "--", "/bin/bash", "-c", netScript(isolated)}
}
