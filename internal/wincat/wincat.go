// Package wincat builds Windows catalog files (.cat): the signed list of
// file hashes that makes a driver package (INF + files) trusted, which
// Microsoft's makecat/inf2cat produce on Windows. A catalog is a PKCS#7
// SignedData whose content is a Certificate Trust List (CTL). This builds
// the version 2 layout inf2cat writes for Windows 10: each file is listed
// twice, by its SHA-256 and its SHA-1 hash (Authenticode for PE images,
// plain for other files), the raw hash being the member's tag, with the
// file name, OSAttr and SPC indirect data repeating the hash.
//
// Build returns the catalog without a signature; osslsigncode signs it
// ("osslsigncode sign -in x.cat ..."), keeping the content.
package wincat

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"hash"
	"sort"
	"time"
	"unicode/utf16"
)

var (
	oidSignedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCTL            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 1}
	oidCatalogList    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 12, 1, 1}
	oidCatalogMember2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 12, 1, 3}
	oidCatNameValue   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 12, 2, 1}
	oidCatMemberInfo2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 12, 2, 3}
	oidSpcIndirect    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}
	oidSpcPEImageData = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15}
	oidSpcCabData     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 25}
	oidSHA1           = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// File is one member of a catalog.
type File struct {
	Name string
	Data []byte
}

// Hash returns a catalog hash of a file (Authenticode for PE images) and
// whether it was hashed as a PE image.
func Hash(data []byte, newHash func() hash.Hash) ([]byte, bool) {
	if h, err := authenticode(data, newHash()); err == nil {
		return h, true
	}
	h := newHash()
	h.Write(data)
	return h.Sum(nil), false
}

// AuthenticodeHash hashes a PE image the way Authenticode does: everything
// but the checksum, the certificate table entry and the certificate table.
func AuthenticodeHash(pe []byte, h hash.Hash) ([]byte, error) { return authenticode(pe, h) }

func authenticode(pe []byte, h hash.Hash) ([]byte, error) {
	le := binary.LittleEndian
	if len(pe) < 0x40 || pe[0] != 'M' || pe[1] != 'Z' {
		return nil, errors.New("not a PE image")
	}
	peOff := int(le.Uint32(pe[0x3c:]))
	if peOff+24 > len(pe) || string(pe[peOff:peOff+4]) != "PE\x00\x00" {
		return nil, errors.New("not a PE image")
	}
	opt := peOff + 24
	if opt+2 > len(pe) {
		return nil, errors.New("truncated PE image")
	}
	var dirs int
	switch le.Uint16(pe[opt:]) {
	case 0x20b: // PE32+
		dirs = opt + 112
	case 0x10b: // PE32
		dirs = opt + 96
	default:
		return nil, errors.New("unknown optional header")
	}
	checksum := opt + 64
	certEntry := dirs + 4*8
	if certEntry+8 > len(pe) {
		return nil, errors.New("truncated PE image")
	}
	headers := int(le.Uint32(pe[opt+60:]))
	certOff, certLen := int(le.Uint32(pe[certEntry:])), int(le.Uint32(pe[certEntry+4:]))
	end := len(pe)
	if certLen > 0 {
		if certOff < headers || certOff+certLen > len(pe) {
			return nil, errors.New("bad certificate table")
		}
		end = certOff
	}
	if headers > end {
		return nil, errors.New("bad SizeOfHeaders")
	}
	h.Write(pe[:checksum])
	h.Write(pe[checksum+4 : certEntry])
	h.Write(pe[certEntry+8 : headers])
	h.Write(pe[headers:end])
	return h.Sum(nil), nil
}

// Catalog ASN.1 structures (Microsoft's CTL with catalog members).

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue // [0] EXPLICIT, built by explicit0
}

// explicit0 wraps an encoded value in [0] EXPLICIT; encoding/asn1 writes
// RawValue fields as they are, ignoring their struct tags.
func explicit0(inner asn1.RawValue) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner.FullBytes}
}

type signedData struct {
	Version     int
	Digests     []algorithm `asn1:"set"`
	Content     contentInfo
	SignerInfos []asn1.RawValue `asn1:"set"`
}

type algorithm struct {
	OID    asn1.ObjectIdentifier
	Params asn1.RawValue `asn1:"optional"`
}

var null = asn1.RawValue{Tag: asn1.TagNull}

type ctl struct {
	Usage      []asn1.ObjectIdentifier
	ListID     []byte
	ThisUpdate time.Time `asn1:"utc"`
	SubjectAlg algorithm
	Subjects   []subject
	Extensions []extension `asn1:"optional,explicit,tag:0"`
}

type subject struct {
	Tag   []byte
	Attrs []asn1.RawValue `asn1:"set"` // encoded attributes, DER-sorted
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type extension struct {
	ID    asn1.ObjectIdentifier
	Value []byte
}

type nameValue struct {
	Name  asn1.RawValue // BMPString
	Flags int
	Value []byte // UTF-16LE, NUL-terminated
}

type spcIndirect struct {
	Data   spcAttr
	Digest digestInfo
}

type spcAttr struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

type digestInfo struct {
	Alg    algorithm
	Digest []byte
}

func bmp(s string) asn1.RawValue {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.BigEndian.PutUint16(b[2*i:], c)
	}
	return asn1.RawValue{Tag: asn1.TagBMPString, Bytes: b}
}

// utf16z is UTF-16LE with a terminating NUL, as catalog tags and
// name/value pairs store strings.
func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00"))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func raw(v any) (asn1.RawValue, error) {
	b, err := asn1.Marshal(v)
	if err != nil {
		return asn1.RawValue{}, err
	}
	var r asn1.RawValue
	_, err = asn1.Unmarshal(b, &r)
	return r, err
}

func ctx(tag int, compound bool, inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: compound, Bytes: inner})
	return b
}

// spcLink is the empty SpcLink inf2cat writes: file [2] { unicode [0] "" }.
func spcLink() []byte { return ctx(2, true, ctx(0, false, nil)) }

// spcPEImageData is SpcPeImageData as inf2cat writes it: flags
// includeResources and includeImportAddressTable (BIT STRING 05 a0), and an
// empty file link: SEQUENCE { flags, [0] { SpcLink } }.
func spcPEImageData() asn1.RawValue {
	bits, _ := asn1.Marshal(asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3})
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(bits, ctx(0, true, spcLink())...)}
}

func rawOf(der []byte) asn1.RawValue {
	var r asn1.RawValue
	_, _ = asn1.Unmarshal(der, &r)
	return r
}

// derSet sorts the encodings of a SET OF, as DER requires.
func derSet(vs []asn1.RawValue) []asn1.RawValue {
	sort.Slice(vs, func(i, j int) bool { return bytes.Compare(vs[i].FullBytes, vs[j].FullBytes) < 0 })
	return vs
}

// Build returns an unsigned catalog listing files, with name/value
// attributes (e.g. "OSAttr": "2:10.0") on every member and the catalog.
func Build(files []File, attrs map[string]string, now time.Time) ([]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("no files")
	}
	listID := make([]byte, 16)
	if _, err := rand.Read(listID); err != nil {
		return nil, err
	}
	c := ctl{
		Usage:      []asn1.ObjectIdentifier{oidCatalogList},
		ListID:     listID,
		ThisUpdate: now.UTC().Truncate(time.Second),
		SubjectAlg: algorithm{OID: oidCatalogMember2, Params: null},
	}
	nameValues := func(extra ...string) ([]asn1.RawValue, error) {
		var out []asn1.RawValue
		kv := make([]string, 0, 2*len(attrs)+len(extra))
		for _, k := range sortedKeys(attrs) {
			kv = append(kv, k, attrs[k])
		}
		kv = append(kv, extra...)
		for i := 0; i < len(kv); i += 2 {
			r, err := raw(nameValue{Name: bmp(kv[i]), Flags: 0x10010001, Value: utf16z(kv[i+1])})
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	}
	for _, f := range files {
		for _, alg := range []struct {
			oid asn1.ObjectIdentifier
			new func() hash.Hash
		}{{oidSHA256, sha256.New}, {oidSHA1, sha1.New}} {
			digest, isPE := Hash(f.Data, alg.new)
			// MemberInfo2 is a CHOICE naming the subject's kind: [0] a PE
			// image, [2] a flat file.
			kind := 2
			data := spcAttr{Type: oidSpcCabData, Value: rawOf(spcLink())}
			if isPE {
				kind = 0
				data = spcAttr{Type: oidSpcPEImageData, Value: spcPEImageData()}
			}
			ind, err := raw(spcIndirect{Data: data, Digest: digestInfo{Alg: algorithm{OID: alg.oid, Params: null}, Digest: digest}})
			if err != nil {
				return nil, err
			}
			nvs, err := nameValues("File", f.Name)
			if err != nil {
				return nil, err
			}
			attrs := []attribute{
				{Type: oidCatMemberInfo2, Values: []asn1.RawValue{rawOf(ctx(kind, false, nil))}},
				{Type: oidSpcIndirect, Values: []asn1.RawValue{ind}},
			}
			for _, nv := range nvs {
				attrs = append(attrs, attribute{Type: oidCatNameValue, Values: []asn1.RawValue{nv}})
			}
			var encoded []asn1.RawValue
			for _, a := range attrs {
				r, err := raw(a)
				if err != nil {
					return nil, err
				}
				encoded = append(encoded, r)
			}
			c.Subjects = append(c.Subjects, subject{Tag: digest, Attrs: derSet(encoded)})
		}
	}
	// Windows looks members up by binary search on the tag: keep them sorted
	// (unsorted, the lookup of some files fails with "the hash for the file
	// is not present in the specified catalog file").
	sort.Slice(c.Subjects, func(i, j int) bool { return bytes.Compare(c.Subjects[i].Tag, c.Subjects[j].Tag) < 0 })
	nvs, err := nameValues()
	if err != nil {
		return nil, err
	}
	for _, nv := range nvs {
		c.Extensions = append(c.Extensions, extension{ID: oidCatNameValue, Value: nv.FullBytes})
	}
	content, err := raw(c)
	if err != nil {
		return nil, err
	}
	sd := signedData{
		Version: 1,
		Digests: []algorithm{{OID: oidSHA256, Params: null}},
		Content: contentInfo{Type: oidCTL, Content: explicit0(content)},
	}
	sdr, err := raw(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{Type: oidSignedData, Content: explicit0(sdr)})
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
