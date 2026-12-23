package symcache

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// minimalPE builds a PE32+ image with one section holding a debug directory
// and an RSDS record.
func minimalPE(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	b := make([]byte, 0x400)
	copy(b, "MZ")
	le.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	fh := b[0x44:]
	le.PutUint16(fh[0:], 0x8664)     // machine
	le.PutUint16(fh[2:], 1)          // sections
	le.PutUint32(fh[4:], 0x5F5E1234) // TimeDateStamp
	le.PutUint16(fh[16:], 240)       // SizeOfOptionalHeader
	oh := b[0x58:]
	le.PutUint16(oh[0:], 0x20b)
	le.PutUint32(oh[56:], 0x3000) // SizeOfImage
	le.PutUint32(oh[108:], 16)    // NumberOfRvaAndSizes
	dd := oh[112:]
	le.PutUint32(dd[6*8:], 0x1000) // debug directory RVA
	le.PutUint32(dd[6*8+4:], 28)
	sh := b[0x58+240:]
	copy(sh, ".rdata")
	le.PutUint32(sh[8:], 0x200)   // VirtualSize
	le.PutUint32(sh[12:], 0x1000) // VirtualAddress
	le.PutUint32(sh[16:], 0x200)  // SizeOfRawData
	le.PutUint32(sh[20:], 0x200)  // PointerToRawData
	de := b[0x200:]
	le.PutUint32(de[12:], 2)     // CODEVIEW
	le.PutUint32(de[16:], 24+15) // SizeOfData: path + NUL
	le.PutUint32(de[24:], 0x240) // PointerToRawData
	cv := b[0x240:]
	copy(cv, "RSDS")
	copy(cv[4:], []byte{0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8})
	le.PutUint32(cv[20:], 1)
	copy(cv[24:], `C:\x\mydrv.pdb`)
	return b
}

func TestKeysAndAddPE(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "mydrv.sys")
	pdb := filepath.Join(dir, "mydrv.pdb")
	os.WriteFile(img, minimalPE(t), 0o644)
	os.WriteFile(pdb, []byte("PDB"), 0o644)
	k, err := Keys(img)
	if err != nil {
		t.Fatal(err)
	}
	if k.Image != "mydrv.sys/5F5E12343000/mydrv.sys" || k.PDB != "mydrv.pdb/123456789ABCDEF001020304050607081/mydrv.pdb" {
		t.Fatalf("keys %+v", k)
	}
	// In memory the record is where its RVA says, not its file offset.
	raw := minimalPE(t)
	at := bytes.Index(raw, []byte("RSDS"))
	entry := make([]byte, 28)
	binary.LittleEndian.PutUint32(entry[12:], 2)
	binary.LittleEndian.PutUint32(entry[16:], 64)
	binary.LittleEndian.PutUint32(entry[20:], 0x5000)
	key, err := MappedPDB(0x4000, 28, func(rva uint32, b []byte) error {
		if rva == 0x4000 {
			copy(b, entry)
		} else if rva == 0x5000 {
			copy(b, raw[at:])
		}
		return nil
	})
	if err != nil || key != k.PDB {
		t.Errorf("in memory: %q, %v", key, err)
	}
	c := New(filepath.Join(dir, "cache"), "off")
	if _, err := c.AddPE(img, pdb); err != nil {
		t.Fatal(err)
	}
	st, size, body := c.Get(t.Context(), "mydrv.pdb/123456789ABCDEF001020304050607081/mydrv.pdb")
	if st != 200 || size != 3 {
		t.Fatalf("get pdb: %d %d", st, size)
	}
	body.Close()
}
