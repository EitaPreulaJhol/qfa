package symcache

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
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
	f, err := pe.Open(image)
	if err != nil {
		return PEKeys{}, err
	}
	defer f.Close()
	var size uint32
	var dbg pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		size = oh.SizeOfImage
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_DEBUG {
			dbg = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
		}
	case *pe.OptionalHeader32:
		size = oh.SizeOfImage
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_DEBUG {
			dbg = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
		}
	default:
		return PEKeys{}, errors.New("no optional header")
	}
	name := filepath.Base(image)
	k := PEKeys{Image: fmt.Sprintf("%s/%08X%X/%s", name, f.FileHeader.TimeDateStamp, size, name)}
	raw, err := os.ReadFile(image)
	if err != nil {
		return k, err
	}
	// Debug directory entries (28 bytes each); type 2 is CodeView.
	off, ok := rvaToOffset(f, dbg.VirtualAddress)
	for i := uint32(0); ok && i+28 <= dbg.Size; i += 28 {
		e := raw[off+i:]
		if len(e) < 28 || binary.LittleEndian.Uint32(e[12:]) != 2 {
			continue
		}
		size := binary.LittleEndian.Uint32(e[16:])
		ptr := binary.LittleEndian.Uint32(e[24:])
		if int(ptr)+int(size) > len(raw) || size < 24 {
			continue
		}
		cv := raw[ptr : ptr+size]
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
		k.PDB = pdb + "/" + id + "/" + pdb
		break
	}
	return k, nil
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
