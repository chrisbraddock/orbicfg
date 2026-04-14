package cfg

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Known answer: at the initial counter value 0x72677456, the derivation
// produces the DES key {0x56 0x3a 0x18 0xee 0x24 0x12 0x84 0xd6}. Incrementing
// the counter by 8 only changes key[0] (the low byte of the counter shifted
// by 0), which is a useful sanity check for the sliding-window math.
func TestRBR850BlockKey(t *testing.T) {
	cases := []struct {
		counter uint32
		want    [rbr850BlockSize]byte
	}{
		{0x72677456, [rbr850BlockSize]byte{0x56, 0x3a, 0x18, 0xee, 0x24, 0x12, 0x84, 0xd6}},
		{0x7267745e, [rbr850BlockSize]byte{0x5e, 0x3a, 0x18, 0xee, 0x24, 0x12, 0x84, 0xd6}},
	}
	for _, c := range cases {
		got := rbr850BlockKey(c.counter)
		assert.Equal(t, c.want, got, "counter 0x%08x", c.counter)
	}
}

func TestRBR850HeaderRoundTrip(t *testing.T) {
	h := &rbr850Header{
		Magic:   0x01020304,
		Len:     rbr850FileSize,
		Cksum:   0xabcd,
		Version: 1,
	}
	b := h.marshalBinary()
	assert.Len(t, b, rbr850HeaderSize)
	got, err := parseRBR850Header(b)
	assert.NoError(t, err)
	assert.Equal(t, h, got)
}

// Self-validating property: IP checksum of the full buffer (with the checksum
// already in place) is 0xffff.
func TestRBR850CksumSelfValidating(t *testing.T) {
	buf := make([]byte, rbr850FileSize)
	// Sprinkle some non-zero bytes so the checksum isn't trivial
	for i := 0; i < len(buf); i += 97 {
		buf[i] = byte(i)
	}
	cksum := rbr850Cksum(buf)
	binary.BigEndian.PutUint16(buf[10:12], cksum)

	var s uint32
	for i := 0; i+1 < len(buf); i += 2 {
		s += uint32(buf[i])<<8 | uint32(buf[i+1])
		s = (s & 0xffff) + (s >> 16)
	}
	assert.Equal(t, uint16(0xffff), uint16(s), "checksum should self-validate to 0xffff")
}

// End-to-end: encrypt a short k=v body, decrypt the result, verify the config
// survives and the firmware prefix is preserved in metadata.
func TestRBR850EncryptDecrypt(t *testing.T) {
	content := []byte("foo=bar\x00baz=qux\x00")
	prefix := []byte("\xde\xad\xbe\xef\x01\x02\x03\x04") // partial; encrypt pads the rest
	md := &Metadata{
		RealMagic: 0x01020304,
		Rng:       RngRBR850,
		RawPrefix: append([]byte{}, prefix...),
	}

	ct, err := encryptRBR850(content, md)
	assert.NoError(t, err)
	assert.Len(t, ct, rbr850FileSize)

	h, pt, outMD, err := decryptRBR850(ct)
	assert.NoError(t, err)
	assert.Equal(t, uint32(0x01020304), h.Magic)
	assert.Equal(t, uint32(rbr850FileSize), h.Len)
	assert.Equal(t, RngRBR850, outMD.Rng)
	// The decrypted config region should contain our entries (possibly with a
	// single trailing NUL, as ToJSON expects).
	assert.True(t, bytes.HasPrefix(pt, content), "plaintext body should start with our content")
	// Firmware prefix round-trips; the bytes beyond what we supplied are zero
	// (encryptRBR850 zero-fills the rest of the prefix slot).
	assert.Len(t, outMD.RawPrefix, rbr850BodyPrefixLen)
	assert.Equal(t, prefix, outMD.RawPrefix[:len(prefix)])
}

// Dispatch sanity: Decrypt() on a buffer of exactly rbr850FileSize bytes must
// route to decryptRBR850, not parseHeader.
func TestRBR850DispatchBySize(t *testing.T) {
	md := &Metadata{RealMagic: 1, Rng: RngRBR850}
	ct, err := encryptRBR850([]byte("k=v\x00"), md)
	assert.NoError(t, err)

	h, _, outMD, err := Decrypt(ct)
	assert.NoError(t, err)
	assert.Equal(t, RngRBR850, outMD.Rng)
	assert.Equal(t, uint32(rbr850FileSize), h.Len)
}
