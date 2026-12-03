package syndbg

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
	"time"
)

var (
	tIP  = net.IPv4(169, 254, 10, 2)
	hIP  = net.IPv4(169, 254, 10, 1)
	tMAC = net.HardwareAddr{0x52, 0x54, 0, 0xaa, 0xaa, 0xaa}
	hMAC = net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3}
)

func TestUDPRoundTrip(t *testing.T) {
	f := UDP(hMAC, tMAC, tIP, hIP, 50000, 50001, []byte("MDBGhello"))
	u, ok := ParseUDP(f)
	if !ok {
		t.Fatal("not parsed")
	}
	if !u.SrcIP.Equal(tIP) || !u.DstIP.Equal(hIP) || u.SrcPort != 50000 || u.DstPort != 50001 || string(u.Payload) != "MDBGhello" {
		t.Fatalf("got %+v", u)
	}
	if checksum(f[14:34]) != 0 {
		t.Fatal("bad IPv4 header checksum")
	}
	// Ethernet minimum-size padding after the datagram must be ignored.
	u, ok = ParseUDP(append(f, 0, 0, 0, 0))
	if !ok || string(u.Payload) != "MDBGhello" {
		t.Fatal("padding not ignored")
	}
}

func TestARP(t *testing.T) {
	a, ok := ParseARP(ARP(1, hMAC, hIP, nil, tIP))
	if !ok || a.Op != 1 || !a.SenderIP.Equal(hIP) || !a.TargetIP.Equal(tIP) || !bytes.Equal(a.SenderMAC, hMAC) {
		t.Fatalf("got %+v %v", a, ok)
	}
}

// pipe returns the two ends of an in-memory full-duplex stream.
func pipe() (net.Conn, net.Conn) { return net.Pipe() }

func TestBridge(t *testing.T) {
	dTarget, dBridge := pipe() // relayed datagrams
	eHost, eBridge := pipe()   // ethernet link to kd
	b := &Bridge{TargetIP: tIP, TargetMAC: tMAC, HostIP: hIP, Port: 50000}
	go b.Run(dBridge, eBridge)

	// kd resolves the target: the bridge answers ARP.
	go WriteFrame(eHost, ARP(1, hMAC, hIP, nil, tIP))
	f, err := ReadFrame(eHost)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := ParseARP(f); !ok || a.Op != 2 || !a.SenderIP.Equal(tIP) {
		t.Fatalf("expected ARP reply, got %x", f)
	}

	// Target -> kd: wrapped in UDP to kd's learned MAC.
	go WriteFrame(dTarget, []byte("from-target"))
	f, err = ReadFrame(eHost)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := ParseUDP(f)
	if !ok || string(u.Payload) != "from-target" || !bytes.Equal(f[0:6], hMAC) || !u.DstIP.Equal(hIP) {
		t.Fatalf("got %x", f)
	}

	// kd -> target: unwrapped; traffic for other addresses is ignored.
	go func() {
		WriteFrame(eHost, UDP(tMAC, hMAC, hIP, net.IPv4(169, 254, 10, 9), 50000, 50000, []byte("not-for-us")))
		WriteFrame(eHost, UDP(tMAC, hMAC, hIP, tIP, 50000, 50000, []byte("from-kd")))
	}()
	d, err := ReadFrame(dTarget)
	if err != nil || string(d) != "from-kd" {
		t.Fatalf("got %q %v", d, err)
	}
}

func TestRelay(t *testing.T) {
	// Pick a free UDP port for the relay.
	tmp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := tmp.LocalAddr().String()
	tmp.Close()
	sock := filepath.Join(t.TempDir(), "s.sock")
	go Relay(addr, sock)

	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond) // let the relay register the client

	// "QEMU" sends a datagram; it arrives framed on the unix side.
	q, err := net.DialUDP("udp", nil, mustUDP(t, addr))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if _, err := q.Write([]byte("MDBG-out")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	d, err := ReadFrame(c)
	if err != nil || string(d) != "MDBG-out" {
		t.Fatalf("got %q %v", d, err)
	}

	// A reply framed on the unix side goes back to the datagram's source.
	if err := WriteFrame(c, []byte("MDBG-in")); err != nil {
		t.Fatal(err)
	}
	_ = q.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := q.Read(buf)
	if err != nil || string(buf[:n]) != "MDBG-in" {
		t.Fatalf("got %q %v", buf[:n], err)
	}
}

func mustUDP(t *testing.T, a string) *net.UDPAddr {
	ua, err := net.ResolveUDPAddr("udp", a)
	if err != nil {
		t.Fatal(err)
	}
	return ua
}
