package symcache

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PEKeys are the symbol server keys of a PE image and of its PDB.
type PEKeys struct {
	Image string // <file>/<TimeDateStamp><SizeOfImage>/<file>
	PDB   string // <pdb>/<GUID><age>/<pdb>, "" without a CodeView record
}

// Keys reads the symbol server keys of a PE image.
func Keys(image string) (PEKeys, error) {
	f, err := os.Open(image)
	if err != nil {
		return PEKeys{}, err
	}
	defer f.Close()
	return KeysFrom(f, filepath.Base(image))
}

// KeysFrom is Keys for an image named name that r reads: only its headers
// and debug directory are read.
func KeysFrom(r io.ReaderAt, name string) (PEKeys, error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return PEKeys{}, err
	}
	defer f.Close()
	var size uint32
	var dbg pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		size = oh.SizeOfImage
		dbg = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
	case *pe.OptionalHeader32:
		size = oh.SizeOfImage
		dbg = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
	default:
		return PEKeys{}, errors.New("no optional header")
	}
	k := PEKeys{Image: fmt.Sprintf("%s/%08X%X/%s", name, f.FileHeader.TimeDateStamp, size, name)}
	// Debug directory entries (28 bytes each).
	off, ok := rvaToOffset(f, dbg.VirtualAddress)
	if !ok || dbg.Size > 28*64 {
		return k, nil
	}
	dir := make([]byte, dbg.Size)
	if _, err := r.ReadAt(dir, int64(off)); err != nil {
		return k, err
	}
	k.PDB, err = pdbKey(dir, 24, func(at uint32, b []byte) error {
		_, err := r.ReadAt(b, int64(at))
		return err
	})
	return k, err
}

// MappedPDB is the key of the PDB of an image in memory, whose debug
// directory is given. read reads by RVA.
func MappedPDB(rva, size uint32, read func(rva uint32, b []byte) error) (string, error) {
	if rva == 0 || size > 28*64 {
		return "", nil
	}
	dir := make([]byte, size)
	if err := read(rva, dir); err != nil {
		return "", err
	}
	return pdbKey(dir, 20, read)
}

// pdbKey finds the CodeView record of a debug directory. field is where an
// entry says how to read it.
func pdbKey(dir []byte, field int, read func(at uint32, b []byte) error) (string, error) {
	for ; len(dir) >= 28; dir = dir[28:] { // type 2 is CodeView
		size := binary.LittleEndian.Uint32(dir[16:])
		if binary.LittleEndian.Uint32(dir[12:]) != 2 || size < 24 || size > 64<<10 {
			continue
		}
		cv := make([]byte, size)
		if err := read(binary.LittleEndian.Uint32(dir[field:]), cv); err != nil {
			return "", err
		}
		if string(cv[:4]) != "RSDS" {
			continue
		}
		g := cv[4:20]
		age := binary.LittleEndian.Uint32(cv[20:])
		path := string(bytes.TrimRight(cv[24:], "\x00"))
		pdb := path[strings.LastIndexAny(path, `/\`)+1:]
		if pdb == "" {
			continue
		}
		id := fmt.Sprintf("%08X%04X%04X%X%X", binary.LittleEndian.Uint32(g[0:]), binary.LittleEndian.Uint16(g[4:]),
			binary.LittleEndian.Uint16(g[6:]), g[8:16], age)
		return pdb + "/" + id + "/" + pdb, nil
	}
	return "", nil
}

func rvaToOffset(f *pe.File, rva uint32) (uint32, bool) {
	if rva == 0 {
		return 0, false
	}
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.Size {
			return rva - s.VirtualAddress + s.Offset, true
		}
	}
	return 0, false
}

// AddPE publishes a locally built image and its PDB, so kd finds them
// through the symbol path like Microsoft's own binaries. It returns the
// keys.
func (c *Cache) AddPE(image, pdb string) (PEKeys, error) {
	k, err := Keys(image)
	if err != nil {
		return k, err
	}
	if err := c.put(k.Image, image); err != nil {
		return k, err
	}
	if pdb != "" {
		if k.PDB == "" {
			return k, errors.New("image has no CodeView record; cannot index its PDB")
		}
		if err := c.put(k.PDB, pdb); err != nil {
			return k, err
		}
	}
	return k, nil
}

func (c *Cache) put(key, src string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	key = strings.ToLower(key)
	dst := filepath.Join(c.Dir, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.misses, key)
	c.mu.Unlock()
	return nil
}
