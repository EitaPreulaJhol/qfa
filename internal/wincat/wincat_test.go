package wincat

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"testing"
	"time"
)

func TestBuildRoundTrip(t *testing.T) {
	inf := []byte("[Version]\r\nSignature=\"$WINDOWS NT$\"\r\n")
	cat, err := Build([]File{{Name: "x.inf", Data: inf}}, map[string]string{"OSAttr": "2:10.0"}, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	var ci contentInfo
	if _, err := asn1.Unmarshal(cat, &ci); err != nil || !ci.Type.Equal(oidSignedData) {
		t.Fatalf("content info: %v %v", err, ci.Type)
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	if !sd.Content.Type.Equal(oidCTL) {
		t.Fatalf("content type %v", sd.Content.Type)
	}
	var c ctl
	if _, err := asn1.Unmarshal(sd.Content.Content.Bytes, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Subjects) != 2 || len(c.Extensions) != 1 {
		t.Fatalf("subjects %d extensions %d", len(c.Subjects), len(c.Extensions))
	}
	s256, s1 := sha256.Sum256(inf), sha1.Sum(inf)
	want := [][]byte{s256[:], s1[:]}
	if bytes.Compare(want[0], want[1]) > 0 {
		want[0], want[1] = want[1], want[0] // members are sorted by tag
	}
	if !bytes.Equal(c.Subjects[0].Tag, want[0]) || !bytes.Equal(c.Subjects[1].Tag, want[1]) {
		t.Fatalf("tags %x %x", c.Subjects[0].Tag, c.Subjects[1].Tag)
	}
	if n := len(c.Subjects[0].Attrs); n != 4 { // member info, SPC, OSAttr, File
		t.Fatalf("%d attributes", n)
	}
}

func TestAuthenticodeRejectsNonPE(t *testing.T) {
	if _, isPE := Hash([]byte("not a PE"), sha1.New); isPE {
		t.Fatal("flat data hashed as PE")
	}
}
