// Package syndbg carries Windows kernel debugging over QEMU's Hyper-V
// synthetic debugger (hv-syndbg).
//
// With hv-syndbg, the guest's KDNET packets leave QEMU as UDP datagrams to
// host_ip:host_port inside the VM container. A relay in the container's
// network namespace (Relay, run as "qfa-server syndbg-relay") forwards them
// over a unix socket to qfa-server, whose Bridge wraps them into
// Ethernet/IPv4/UDP frames on the debugger VM's private NIC link (a QEMU
// stream netdev), answering ARP for a synthetic target address. kd.exe in
// the debugger VM sees an ordinary KDNET target.
package syndbg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
)

// ReadFrame reads one length-prefixed frame (4-byte big-endian length), the
// framing of QEMU stream netdevs, also used for relayed datagrams.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > 1<<16 {
		return nil, fmt.Errorf("frame of %d bytes", n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// WriteFrame writes one length-prefixed frame.
func WriteFrame(w io.Writer, b []byte) error {
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err := w.Write(buf)
	return err
}

// Relay forwards datagrams between a UDP socket (where QEMU's hv-syndbg
// sends) and the client of a unix stream socket. Replies go to the address
// the last datagram came from. It serves one client at a time.
func Relay(udpAddr, sockPath string) error {
	ua, err := net.ResolveUDPAddr("udp", udpAddr)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0o666)

	var (
		mu   sync.Mutex
		cur  net.Conn
		peer atomic.Pointer[net.UDPAddr]
	)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			peer.Store(from)
			mu.Lock()
			c := cur
			mu.Unlock()
			if c != nil {
				_ = WriteFrame(c, buf[:n])
			}
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		mu.Lock()
		if cur != nil {
			cur.Close()
		}
		cur = c
		mu.Unlock()
		go func(c net.Conn) {
			defer c.Close()
			for {
				d, err := ReadFrame(c)
				if err != nil {
					return
				}
				if p := peer.Load(); p != nil {
					_, _ = uc.WriteToUDP(d, p)
				}
			}
		}(c)
	}
}

// Bridge translates between relayed datagrams and Ethernet frames.
type Bridge struct {
	TargetIP  net.IP           // synthetic address the target appears at
	TargetMAC net.HardwareAddr // synthetic MAC
	HostIP    net.IP           // kd's address on the link
	Port      uint16           // KDNET port (both ends)

	hostMAC atomic.Pointer[net.HardwareAddr]
	wmu     sync.Mutex

	ToHost, ToTarget atomic.Int64
}

var errNotIPv4 = errors.New("syndbg: addresses must be IPv4")

// Run copies until either side fails, then returns that error.
func (b *Bridge) Run(dgram, eth io.ReadWriter) error {
	if b.TargetIP.To4() == nil || b.HostIP.To4() == nil {
		return errNotIPv4
	}
	errc := make(chan error, 2)
	go func() { errc <- b.fromTarget(dgram, eth) }()
	go func() { errc <- b.fromLink(dgram, eth) }()
	return <-errc
}

func (b *Bridge) sendEth(eth io.Writer, f []byte) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	return WriteFrame(eth, f)
}

func (b *Bridge) fromTarget(dgram io.Reader, eth io.Writer) error {
	for {
		d, err := ReadFrame(dgram)
		if err != nil {
			return err
		}
		hm := b.hostMAC.Load()
		if hm == nil {
			// Resolve kd's MAC; this datagram is dropped, KDNET retries.
			if err := b.sendEth(eth, ARP(1, b.TargetMAC, b.TargetIP, nil, b.HostIP)); err != nil {
				return err
			}
			continue
		}
		if err := b.sendEth(eth, UDP(*hm, b.TargetMAC, b.TargetIP, b.HostIP, b.Port, b.Port, d)); err != nil {
			return err
		}
		b.ToHost.Add(int64(len(d)))
	}
}

func (b *Bridge) fromLink(dgram io.Writer, eth io.ReadWriter) error {
	tip, hip := b.TargetIP.To4(), b.HostIP.To4()
	for {
		f, err := ReadFrame(eth)
		if err != nil {
			return err
		}
		if a, ok := ParseARP(f); ok {
			if a.SenderIP.Equal(hip) {
				mac := append(net.HardwareAddr(nil), a.SenderMAC...)
				b.hostMAC.Store(&mac)
			}
			if a.Op == 1 && a.TargetIP.Equal(tip) {
				if err := b.sendEth(eth, ARP(2, b.TargetMAC, b.TargetIP, a.SenderMAC, a.SenderIP)); err != nil {
					return err
				}
			}
			continue
		}
		u, ok := ParseUDP(f)
		if !ok || !u.DstIP.Equal(tip) || u.DstPort != b.Port {
			continue
		}
		if u.SrcIP.Equal(hip) && b.hostMAC.Load() == nil {
			mac := append(net.HardwareAddr(nil), u.SrcMAC...)
			b.hostMAC.Store(&mac)
		}
		if err := WriteFrame(dgram, u.Payload); err != nil {
			return err
		}
		b.ToTarget.Add(int64(len(u.Payload)))
	}
}

var broadcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// ARP builds an ARP request (op 1, dstMAC ignored) or reply (op 2).
func ARP(op uint16, srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) []byte {
	f := make([]byte, 42)
	eth := broadcast
	tha := net.HardwareAddr(make([]byte, 6))
	if op == 2 {
		eth, tha = dstMAC, dstMAC
	}
	copy(f[0:6], eth)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0806)
	binary.BigEndian.PutUint16(f[14:16], 1)      // ethernet
	binary.BigEndian.PutUint16(f[16:18], 0x0800) // IPv4
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], op)
	copy(f[22:28], srcMAC)
	copy(f[28:32], srcIP.To4())
	copy(f[32:38], tha)
	copy(f[38:42], dstIP.To4())
	return f
}

// ARPPacket is a parsed ARP frame.
type ARPPacket struct {
	Op                 uint16
	SenderMAC          net.HardwareAddr
	SenderIP, TargetIP net.IP
}

// ParseARP parses an Ethernet/ARP (IPv4) frame.
func ParseARP(f []byte) (ARPPacket, bool) {
	if len(f) < 42 || binary.BigEndian.Uint16(f[12:14]) != 0x0806 {
		return ARPPacket{}, false
	}
	return ARPPacket{
		Op:        binary.BigEndian.Uint16(f[20:22]),
		SenderMAC: net.HardwareAddr(f[22:28]),
		SenderIP:  net.IP(f[28:32]),
		TargetIP:  net.IP(f[38:42]),
	}, true
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// UDP builds an Ethernet/IPv4/UDP frame (UDP checksum 0, allowed on IPv4).
func UDP(dstMAC, srcMAC net.HardwareAddr, srcIP, dstIP net.IP, sport, dport uint16, payload []byte) []byte {
	f := make([]byte, 14+20+8+len(payload))
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // don't fragment
	ip[8], ip[9] = 64, 17
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	u := f[34:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	return f
}

// UDPPacket is a parsed Ethernet/IPv4/UDP frame.
type UDPPacket struct {
	SrcMAC           net.HardwareAddr
	SrcIP, DstIP     net.IP
	SrcPort, DstPort uint16
	Payload          []byte
}

// ParseUDP parses an unfragmented Ethernet/IPv4/UDP frame.
func ParseUDP(f []byte) (UDPPacket, bool) {
	if len(f) < 14+20+8 || binary.BigEndian.Uint16(f[12:14]) != 0x0800 {
		return UDPPacket{}, false
	}
	ip := f[14:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || ip[9] != 17 || len(ip) < ihl+8 {
		return UDPPacket{}, false
	}
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 { // fragments
		return UDPPacket{}, false
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total > len(ip) || total < ihl+8 {
		return UDPPacket{}, false
	}
	u := ip[ihl:total]
	ulen := int(binary.BigEndian.Uint16(u[4:6]))
	if ulen < 8 || ulen > len(u) {
		return UDPPacket{}, false
	}
	return UDPPacket{
		SrcMAC:  net.HardwareAddr(f[6:12]),
		SrcIP:   net.IP(ip[12:16]),
		DstIP:   net.IP(ip[16:20]),
		SrcPort: binary.BigEndian.Uint16(u[0:2]),
		DstPort: binary.BigEndian.Uint16(u[2:4]),
		Payload: u[8:ulen],
	}, true
}
