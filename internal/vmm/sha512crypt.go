package vmm

import (
	"crypto/rand"
	"crypto/sha512"
	"strings"
)

// SHA-512 crypt ("$6$", Ulrich Drepper's specification, 5000 rounds): the
// form cloud-init's passwd takes, so qfa keeps no guest password in the
// clear.

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func isCryptHash(s string) bool {
	return strings.HasPrefix(s, "$6$") || strings.HasPrefix(s, "$5$") || strings.HasPrefix(s, "$y$")
}

func sha512Crypt(password string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = cryptAlphabet[int(b[i])%len(cryptAlphabet)]
	}
	return sha512CryptSalt(password, string(salt))
}

func sha512CryptSalt(password, salt string) string {
	const rounds = 5000
	if len(salt) > 16 {
		salt = salt[:16]
	}
	pw, s := []byte(password), []byte(salt)

	alt := sha512.New()
	alt.Write(pw)
	alt.Write(s)
	alt.Write(pw)
	altSum := alt.Sum(nil)

	a := sha512.New()
	a.Write(pw)
	a.Write(s)
	n := len(pw)
	for ; n > 64; n -= 64 {
		a.Write(altSum)
	}
	a.Write(altSum[:n])
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 != 0 {
			a.Write(altSum)
		} else {
			a.Write(pw)
		}
	}
	aSum := a.Sum(nil)

	dp := sha512.New()
	for range len(pw) {
		dp.Write(pw)
	}
	dpSum := dp.Sum(nil)
	p := make([]byte, 0, len(pw))
	for n := len(pw); n > 0; n -= 64 {
		p = append(p, dpSum[:min(n, 64)]...)
	}

	ds := sha512.New()
	for range 16 + int(aSum[0]) {
		ds.Write(s)
	}
	dsSum := ds.Sum(nil)
	sb := make([]byte, 0, len(s))
	for n := len(s); n > 0; n -= 64 {
		sb = append(sb, dsSum[:min(n, 64)]...)
	}

	c := aSum
	for i := range rounds {
		h := sha512.New()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(sb)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$6$" + salt + "$")
	enc := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for range n {
			out.WriteByte(cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10},
		{53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	for _, o := range order {
		enc(c[o[0]], c[o[1]], c[o[2]], 4)
	}
	enc(0, 0, c[63], 2)
	return out.String()
}
