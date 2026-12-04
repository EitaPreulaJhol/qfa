// Package pcap reads the classic pcap files QEMU's filter-dump writes and
// summarizes them: protocols, flows and the first packets, one line each,
// enough for an agent to see what a network driver sent and received.
package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Summary describes a capture.
type Summary struct {
	Packets   int            `json:"packets"`
	Bytes     int64          `json:"bytes"`
	Truncated int            `json:"truncated_packets,omitempty"` // captured shorter than on the wire
	Duration  float64        `json:"duration_s"`
	Protocols map[string]int `json:"protocols"`
	Flows     []Flow         `json:"flows,omitempty"`
	First     []string       `json:"packets_list,omitempty"`
	Malformed int            `json:"malformed,omitempty"`
}

// Flow is a conversation between two endpoints (both directions).
type Flow struct {
	Proto   string `json:"proto"`
	A       string `json:"a"`
	B       string `json:"b"`
	Packets int    `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// Packet is a decoded packet.
type Packet struct {
	Time     time.Time
	Len      int // on the wire
	Proto    string
	Src, Dst string // addresses (with ports for TCP/UDP)
	Info     string
}

// Read decodes a pcap stream (Ethernet link type).
func Read(r io.Reader, maxList int) (*Summary, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("pcap header: %w", err)
	}
	var bo binary.ByteOrder
	nano := false
	switch binary.LittleEndian.Uint32(hdr[:]) {
	case 0xa1b2c3d4:
		bo = binary.LittleEndian
	case 0xa1b23c4d:
		bo, nano = binary.LittleEndian, true
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, nano = binary.BigEndian, true
	default:
		return nil, errors.New("not a pcap file")
	}
	if lt := bo.Uint32(hdr[20:]); lt != 1 {
		return nil, fmt.Errorf("link type %d (want Ethernet)", lt)
	}
	s := &Summary{Protocols: map[string]int{}}
	flows := map[string]*Flow{}
	var first, last time.Time
	var rec [16]byte
	for {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, err
		}
		sec, frac := bo.Uint32(rec[0:]), bo.Uint32(rec[4:])
		incl, orig := bo.Uint32(rec[8:]), bo.Uint32(rec[12:])
		if incl > 1<<18 {
			return nil, fmt.Errorf("packet %d: bad length %d", s.Packets+1, incl)
		}
		data := make([]byte, incl)
		if _, err := io.ReadFull(r, data); err != nil {
			break // a capture still being written
		}
		ns := int64(frac) * 1000
		if nano {
			ns = int64(frac)
		}
		t := time.Unix(int64(sec), ns).UTC()
		if s.Packets == 0 {
			first = t
		}
		last = t
		s.Packets++
		s.Bytes += int64(orig)
		if incl < orig {
			s.Truncated++
		}
		p := Decode(data)
		p.Time, p.Len = t, int(orig)
		if p.Proto == "malformed" {
			s.Malformed++
		}
		s.Protocols[p.Proto]++
		if p.Src != "" {
			a, b := p.Src, p.Dst
			if b < a {
				a, b = b, a
			}
			k := p.Proto + " " + a + " " + b
			f := flows[k]
			if f == nil {
				f = &Flow{Proto: p.Proto, A: a, B: b}
				flows[k] = f
			}
			f.Packets++
			f.Bytes += int64(orig)
		}
		if len(s.First) < maxList {
			s.First = append(s.First, fmt.Sprintf("%.6f %s %d %s", t.Sub(first).Seconds(), p.Proto, p.Len, strings.TrimSpace(p.Src+" > "+p.Dst+" "+p.Info)))
		}
	}
	s.Duration = last.Sub(first).Seconds()
	for _, f := range flows {
		s.Flows = append(s.Flows, *f)
	}
	sort.Slice(s.Flows, func(i, j int) bool { return s.Flows[i].Bytes > s.Flows[j].Bytes })
	if len(s.Flows) > 32 {
		s.Flows = s.Flows[:32]
	}
	return s, nil
}

// Decode decodes an Ethernet frame.
func Decode(b []byte) Packet {
	if len(b) < 14 {
		return Packet{Proto: "malformed"}
	}
	et := binary.BigEndian.Uint16(b[12:])
	payload := b[14:]
	if et == 0x8100 && len(b) >= 18 { // VLAN
		et = binary.BigEndian.Uint16(b[16:])
		payload = b[18:]
	}
	mac := func(m []byte) string {
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
	}
	switch et {
	case 0x0806:
		return arp(payload)
	case 0x0800:
		return ipv4(payload)
	case 0x86dd:
		return ipv6(payload)
	}
	return Packet{Proto: fmt.Sprintf("ether 0x%04x", et), Src: mac(b[6:12]), Dst: mac(b[0:6])}
}

func arp(b []byte) Packet {
	if len(b) < 28 {
		return Packet{Proto: "malformed"}
	}
	op := binary.BigEndian.Uint16(b[6:])
	sip, _ := netip.AddrFromSlice(b[14:18])
	tip, _ := netip.AddrFromSlice(b[24:28])
	info := "request who-has " + tip.String()
	if op == 2 {
		info = fmt.Sprintf("reply %s is-at %02x:%02x:%02x:%02x:%02x:%02x", sip, b[8], b[9], b[10], b[11], b[12], b[13])
	}
	return Packet{Proto: "arp", Src: sip.String(), Dst: tip.String(), Info: info}
}

func ipv4(b []byte) Packet {
	if len(b) < 20 || b[0]>>4 != 4 {
		return Packet{Proto: "malformed"}
	}
	ihl := int(b[0]&0xf) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{Proto: "malformed"}
	}
	src, _ := netip.AddrFromSlice(b[12:16])
	dst, _ := netip.AddrFromSlice(b[16:20])
	if off := binary.BigEndian.Uint16(b[6:]) & 0x1fff; off != 0 {
		return Packet{Proto: "ipv4-fragment", Src: src.String(), Dst: dst.String()}
	}
	return l4(b[9], src, dst, b[ihl:])
}

func ipv6(b []byte) Packet {
	if len(b) < 40 {
		return Packet{Proto: "malformed"}
	}
	src, _ := netip.AddrFromSlice(b[8:24])
	dst, _ := netip.AddrFromSlice(b[24:40])
	next, rest := b[6], b[40:]
	// Extension headers (hop-by-hop, e.g. in MLD; routing; destination).
	for i := 0; i < 4 && (next == 0 || next == 43 || next == 60); i++ {
		if len(rest) < 8 || len(rest) < (int(rest[1])+1)*8 {
			return Packet{Proto: "malformed"}
		}
		next, rest = rest[0], rest[(int(rest[1])+1)*8:]
	}
	return l4(next, src, dst, rest)
}

func l4(proto byte, src, dst netip.Addr, b []byte) Packet {
	ap := func(a netip.Addr, port uint16) string { return netip.AddrPortFrom(a, port).String() }
	switch proto {
	case 6:
		if len(b) < 20 {
			return Packet{Proto: "malformed"}
		}
		sp, dp := binary.BigEndian.Uint16(b[0:]), binary.BigEndian.Uint16(b[2:])
		fl := b[13]
		var flags []string
		for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG"} {
			if fl&(1<<i) != 0 {
				flags = append(flags, n)
			}
		}
		hl := int(b[12]>>4) * 4
		return Packet{Proto: "tcp", Src: ap(src, sp), Dst: ap(dst, dp), Info: fmt.Sprintf("[%s] seq=%d len=%d", strings.Join(flags, ","), binary.BigEndian.Uint32(b[4:]), max(len(b)-hl, 0))}
	case 17:
		if len(b) < 8 {
			return Packet{Proto: "malformed"}
		}
		sp, dp := binary.BigEndian.Uint16(b[0:]), binary.BigEndian.Uint16(b[2:])
		p := Packet{Proto: "udp", Src: ap(src, sp), Dst: ap(dst, dp), Info: fmt.Sprintf("len=%d", len(b)-8)}
		switch {
		case sp == 53 || dp == 53:
			p.Proto = "dns"
		case sp == 67 || dp == 67 || sp == 68 || dp == 68:
			p.Proto = "dhcp"
		}
		return p
	case 1, 58:
		name := "icmp"
		if proto == 58 {
			name = "icmp6"
		}
		info := ""
		if len(b) >= 2 {
			info = fmt.Sprintf("type=%d code=%d", b[0], b[1])
			switch {
			case proto == 1 && b[0] == 8, proto == 58 && b[0] == 128:
				info = "echo request"
			case proto == 1 && b[0] == 0, proto == 58 && b[0] == 129:
				info = "echo reply"
			}
		}
		return Packet{Proto: name, Src: src.String(), Dst: dst.String(), Info: info}
	}
	return Packet{Proto: fmt.Sprintf("ip-proto-%d", proto), Src: src.String(), Dst: dst.String()}
}
