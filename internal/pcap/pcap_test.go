package pcap

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func frame(et uint16, payload []byte) []byte {
	b := make([]byte, 14)
	copy(b, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	binary.BigEndian.PutUint16(b[12:], et)
	return append(b, payload...)
}

func ip4(proto byte, l4 []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	h[9] = proto
	copy(h[12:], []byte{10, 0, 2, 15})
	copy(h[16:], []byte{10, 0, 2, 2})
	return append(h, l4...)
}

func TestRead(t *testing.T) {
	var buf bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(h[20:], 1)
	buf.Write(h)
	add := func(sec uint32, d []byte) {
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r[0:], sec)
		binary.LittleEndian.PutUint32(r[8:], uint32(len(d)))
		binary.LittleEndian.PutUint32(r[12:], uint32(len(d)))
		buf.Write(r)
		buf.Write(d)
	}
	icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	add(100, frame(0x0800, ip4(1, icmp)))
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 80)
	tcp[12], tcp[13] = 0x50, 0x02
	add(101, frame(0x0800, ip4(6, tcp)))
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], 5353)
	binary.BigEndian.PutUint16(udp[2:], 53)
	add(102, frame(0x0800, ip4(17, udp)))
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[6:], 1)
	copy(arp[24:], []byte{10, 0, 2, 2})
	add(102, frame(0x0806, arp))
	s, err := Read(&buf, 10)
	if err != nil {
		t.Fatal(err)
	}
	if s.Packets != 4 || s.Protocols["icmp"] != 1 || s.Protocols["tcp"] != 1 || s.Protocols["dns"] != 1 || s.Protocols["arp"] != 1 || s.Duration != 2 {
		t.Errorf("%+v", s)
	}
	if !strings.Contains(s.First[1], "tcp 54 10.0.2.15:40000 > 10.0.2.2:80 [SYN]") || !strings.Contains(s.First[0], "echo request") || !strings.Contains(s.First[3], "who-has 10.0.2.2") {
		t.Errorf("%q", s.First)
	}
	if _, err := Read(strings.NewReader("garbage that is not pcap...."), 1); err == nil {
		t.Errorf("garbage accepted")
	}
}
