// Package exfat writes a minimal disk image holding one file: an MBR with
// one partition formatted exFAT, whose only file occupies contiguous clusters
// at a known offset. The caller writes the file's bytes there itself, so a
// multi-GB crash dump can be handed to a Windows VM as a disk with one
// in-kernel copy (or none), instead of going through a filesystem tool.
package exfat

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
	"unicode"
	"unicode/utf16"
)

const (
	sectorShift  = 9
	sector       = 1 << sectorShift
	clusterShift = 20 // 1 MiB clusters
	cluster      = 1 << clusterShift
	spcShift     = clusterShift - sectorShift

	partStart  = 2048 // sectors (1 MiB), as partitioning tools align
	fatOffset  = 2048 // sectors into the volume
	fatLength  = 2048
	heapOffset = 4096 // sectors into the volume (2 MiB)

	bitmapCluster = 2
	upcaseCluster = 3
	rootCluster   = 4
	fileCluster   = 5
)

// Layout describes a written image.
type Layout struct {
	DataOffset int64 // where the file's bytes go, from the start of the disk
	DiskSize   int64 // total image size
}

// Plan computes the layout for a file of size bytes.
func Plan(size int64) Layout {
	fileClusters := (size + cluster - 1) / cluster
	vol := int64(heapOffset)*sector + (fileCluster-2+fileClusters)*cluster
	return Layout{
		DataOffset: partStart*sector + heapOffset*sector + (fileCluster-2)*cluster,
		DiskSize:   partStart*sector + vol,
	}
}

// Write writes the metadata of an image with one file (name, size bytes,
// modified at mtime) to w, which must be sized to Plan(size).DiskSize (or
// grow on write). The file's data region is left for the caller.
func Write(w io.WriterAt, label, name string, size int64, mtime time.Time) (Layout, error) {
	if len(name) == 0 || len(name) > 255 || len(label) > 11 {
		return Layout{}, errors.New("bad name or label")
	}
	l := Plan(size)
	fileClusters := uint32((size + cluster - 1) / cluster)
	clusterCount := fileCluster - 2 + fileClusters
	volSectors := uint64(heapOffset) + uint64(clusterCount)<<spcShift
	if clusterCount+2 > fatLength*sector/4 {
		return Layout{}, errors.New("file too large for this layout")
	}
	vbase := int64(partStart) * sector
	put := func(off int64, b []byte) error {
		_, err := w.WriteAt(b, off)
		return err
	}

	// MBR with one exFAT/NTFS-type partition.
	mbr := make([]byte, sector)
	binary.LittleEndian.PutUint32(mbr[440:], uint32(time.Now().UnixNano()))
	pe := mbr[446:]
	copy(pe, []byte{0x00, 0xfe, 0xff, 0xff, 0x07, 0xfe, 0xff, 0xff})
	binary.LittleEndian.PutUint32(pe[8:], partStart)
	binary.LittleEndian.PutUint32(pe[12:], uint32(volSectors))
	mbr[510], mbr[511] = 0x55, 0xaa
	if err := put(0, mbr); err != nil {
		return l, err
	}

	// Boot region: main boot sector, 8 extended boot sectors, OEM and
	// reserved sectors, checksum sector; then the backup copy.
	boot := make([]byte, 12*sector)
	bs := boot[:sector]
	copy(bs, []byte{0xeb, 0x76, 0x90})
	copy(bs[3:], "EXFAT   ")
	le := binary.LittleEndian
	le.PutUint64(bs[64:], partStart)
	le.PutUint64(bs[72:], volSectors)
	le.PutUint32(bs[80:], fatOffset)
	le.PutUint32(bs[84:], fatLength)
	le.PutUint32(bs[88:], heapOffset)
	le.PutUint32(bs[92:], clusterCount)
	le.PutUint32(bs[96:], rootCluster)
	le.PutUint32(bs[100:], uint32(time.Now().Unix()))
	le.PutUint16(bs[104:], 0x0100)
	bs[108] = sectorShift
	bs[109] = spcShift
	bs[110] = 1    // NumberOfFats
	bs[111] = 0x80 // DriveSelect
	bs[112] = 100  // PercentInUse
	bs[510], bs[511] = 0x55, 0xaa
	for i := 1; i <= 8; i++ {
		s := boot[i*sector:]
		s[510], s[511] = 0x55, 0xaa
	}
	var sum uint32
	for i, c := range boot[:11*sector] {
		if i == 106 || i == 107 || i == 112 {
			continue
		}
		sum = (sum<<31 | sum>>1) + uint32(c)
	}
	for i := 11 * sector; i < 12*sector; i += 4 {
		le.PutUint32(boot[i:], sum)
	}
	if err := put(vbase, boot); err != nil {
		return l, err
	}
	if err := put(vbase+12*sector, boot); err != nil {
		return l, err
	}

	// FAT: media/reserved entries, then a chain per object.
	fat := make([]byte, (clusterCount+2)*4)
	le.PutUint32(fat[0:], 0xfffffff8)
	le.PutUint32(fat[4:], 0xffffffff)
	for _, c := range []uint32{bitmapCluster, upcaseCluster, rootCluster} {
		le.PutUint32(fat[c*4:], 0xffffffff)
	}
	for i := uint32(0); i < fileClusters; i++ {
		next := uint32(fileCluster + i + 1)
		if i == fileClusters-1 {
			next = 0xffffffff
		}
		le.PutUint32(fat[(fileCluster+i)*4:], next)
	}
	if err := put(vbase+fatOffset*sector, fat); err != nil {
		return l, err
	}

	heap := vbase + heapOffset*sector
	at := func(c uint32) int64 { return heap + int64(c-2)*cluster }

	// Allocation bitmap: every cluster is in use.
	bitmap := make([]byte, (clusterCount+7)/8)
	for i := uint32(0); i < clusterCount; i++ {
		bitmap[i/8] |= 1 << (i % 8)
	}
	if err := put(at(bitmapCluster), bitmap); err != nil {
		return l, err
	}

	// Up-case table (simple BMP case mapping), stored compressed as the
	// spec allows: a run of n identity entries becomes 0xFFFF, n. Besides
	// being small, this keeps fsck.exfat happy: it checksums the table with
	// a 16-bit length, so a full 128 KiB table reads as corrupted there.
	table := upcaseTable()
	upcase := compressUpcase(table)
	var usum uint32
	for _, c := range upcase {
		usum = (usum<<31 | usum>>1) + uint32(c)
	}
	if err := put(at(upcaseCluster), upcase); err != nil {
		return l, err
	}

	// Root directory: label, bitmap, up-case table, the file.
	root := make([]byte, 0, 32*32) // fixed capacity: entry() hands out slices into it
	entry := func() []byte { e := make([]byte, 32); root = append(root, e...); return root[len(root)-32:] }
	lbl := utf16.Encode([]rune(label))
	e := entry()
	e[0], e[1] = 0x83, byte(len(lbl))
	for i, c := range lbl {
		le.PutUint16(e[2+2*i:], c)
	}
	e = entry()
	e[0] = 0x81
	le.PutUint32(e[20:], bitmapCluster)
	le.PutUint64(e[24:], uint64(len(bitmap)))
	e = entry()
	e[0] = 0x82
	le.PutUint32(e[4:], usum)
	le.PutUint32(e[20:], upcaseCluster)
	le.PutUint64(e[24:], uint64(len(upcase)))

	nm := utf16.Encode([]rune(name))
	nameEntries := (len(nm) + 14) / 15
	start := len(root)
	f := entry()
	f[0], f[1] = 0x85, byte(1+nameEntries)
	le.PutUint16(f[4:], 0x01) // read-only
	ts := timestamp(mtime)
	le.PutUint32(f[8:], ts)
	le.PutUint32(f[12:], ts)
	le.PutUint32(f[16:], ts)
	st := entry()
	st[0], st[1] = 0xc0, 0x03 // AllocationPossible | NoFatChain
	st[3] = byte(len(nm))
	var hash uint16
	for _, c := range nm {
		u := table[c]
		hash = (hash<<15 | hash>>1) + u&0xff
		hash = (hash<<15 | hash>>1) + u>>8
	}
	le.PutUint16(st[4:], hash)
	le.PutUint64(st[8:], uint64(size))
	le.PutUint32(st[20:], fileCluster)
	le.PutUint64(st[24:], uint64(size))
	for i := 0; i < nameEntries; i++ {
		n := entry()
		n[0] = 0xc1
		for j := 0; j < 15 && i*15+j < len(nm); j++ {
			le.PutUint16(n[2+2*j:], nm[i*15+j])
		}
	}
	var ssum uint16
	for i, c := range root[start:] {
		if i == 2 || i == 3 {
			continue
		}
		ssum = (ssum<<15 | ssum>>1) + uint16(c)
	}
	le.PutUint16(root[start+2:], ssum)
	if err := put(at(rootCluster), root); err != nil {
		return l, err
	}
	return l, nil
}

// timestamp is exFAT's DOS-style local timestamp (UTC here; offsets unset).
func timestamp(t time.Time) uint32 {
	t = t.UTC()
	if t.Year() < 1980 {
		t = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return uint32(t.Year()-1980)<<25 | uint32(t.Month())<<21 | uint32(t.Day())<<16 |
		uint32(t.Hour())<<11 | uint32(t.Minute())<<5 | uint32(t.Second()/2)
}

// upcaseTable maps every BMP code unit to its simple upper case.
func upcaseTable() []uint16 {
	t := make([]uint16, 0x10000)
	for ch := range t {
		u := unicode.ToUpper(rune(ch))
		if u > 0xffff || (ch >= 0xd800 && ch <= 0xdfff) {
			u = rune(ch)
		}
		t[ch] = uint16(u)
	}
	return t
}

// compressUpcase encodes t in the exFAT compressed form: identity runs of
// three or more entries (and any identity entry 0xFFFF, which would read as
// the run marker) become 0xFFFF followed by the run length.
func compressUpcase(t []uint16) []byte {
	var out []uint16
	for i := 0; i < len(t); {
		j := i
		for j < len(t) && t[j] == uint16(j) && j-i < 0xffff {
			j++
		}
		if n := j - i; n >= 3 || (n > 0 && j == len(t) && t[len(t)-1] == 0xffff) {
			out = append(out, 0xffff, uint16(n))
			i = j
			continue
		}
		out = append(out, t[i])
		i++
	}
	b := make([]byte, 2*len(out))
	for i, v := range out {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return b
}
