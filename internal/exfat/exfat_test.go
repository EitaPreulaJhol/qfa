package exfat

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestWrite builds an image with a small file; set QFA_EXFAT_OUT to keep it
// (for fsck.exfat).
func TestWrite(t *testing.T) {
	dir := t.TempDir()
	if d := os.Getenv("QFA_EXFAT_OUT"); d != "" {
		dir = d
	}
	data := bytes.Repeat([]byte("dumpdata"), 300000) // 2.4 MB: 3 clusters
	f, err := os.Create(filepath.Join(dir, "disk.img"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := Write(f, "QFADUMP", "20261203T142020.dmp", int64(len(data)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(data, l.DataOffset); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(l.DiskSize); err != nil {
		t.Fatal(err)
	}
	if l.DataOffset != (2048+4096)*512+3<<20 || l.DiskSize != l.DataOffset+3<<20 {
		t.Fatalf("layout %+v", l)
	}
	var b [512]byte
	f.ReadAt(b[:], 2048*512)
	if string(b[3:11]) != "EXFAT   " || binary.LittleEndian.Uint32(b[92:]) != 6 {
		t.Fatalf("boot sector: %q clusters=%d", b[3:11], binary.LittleEndian.Uint32(b[92:]))
	}
}

// TestUpcaseCompression decompresses the table as the spec describes.
func TestUpcaseCompression(t *testing.T) {
	table := upcaseTable()
	c := compressUpcase(table)
	if len(c) >= 0x10000 {
		t.Fatalf("compressed table is %d bytes", len(c))
	}
	out := make([]uint16, 0x10000)
	for k := range out {
		out[k] = uint16(k)
	}
	k := 0
	for i := 0; i < len(c); i += 2 {
		v := binary.LittleEndian.Uint16(c[i:])
		if v == 0xffff && i+2 < len(c) {
			i += 2
			k += int(binary.LittleEndian.Uint16(c[i:]))
			continue
		}
		out[k] = v
		k++
	}
	if k != 0x10000 {
		t.Fatalf("decompressed %d entries", k)
	}
	for ch := range out {
		if out[ch] != table[ch] {
			t.Fatalf("entry %#x: %#x, want %#x", ch, out[ch], table[ch])
		}
	}
	if table['a'] != 'A' || table[0xe9] != 0xc9 {
		t.Fatal("mapping")
	}
}
