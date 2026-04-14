package cfg

import (
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
)

// The RBR850 (firmware V7.2.8.x) uses a different cipher than the XOR-with-rand(3)
// scheme in cfg.go. Reversed from /usr/sbin/httpd, function FUN_001392ec.
//
// Layout:
//   - fixed total size of rbr850FileSize bytes (24-byte header + 131072-byte body)
//   - entire buffer (including header) is DES-ECB encrypted in 8-byte blocks
//   - each block uses a different DES key, derived from a rolling 32-bit counter
//     seeded with the bytes "Ntgr" + 8 (little-endian) and incremented by 8 per block
//   - the counter plus bytes 4..6 of "NtgrBak\0" are combined to form each block key
//   - header is big-endian, and its checksum is an IP-style 16-bit checksum
//
// The RBR850 header is itself ciphertext, so dispatch to this path cannot rely on
// the usual header-magic lookup — Decrypt uses the unique file size as the signal.
const (
	RngRBR850 = "rbr850"

	rbr850FileSize   = 0x20018 // 131096: 24-byte header + 131072-byte body
	rbr850HeaderSize = 24
	rbr850BlockSize  = 8
	rbr850InitCtr    = 0x72677456 // "Ntgr" LE + 8

	// Within the body, the first rbr850BodyPrefixLen bytes are a firmware-internal
	// header (not key=value pairs) and the tail is 0xff NAND erase padding.
	// The decrypted body layout is: [prefix][null-terminated k=v region][0xff padding]
	rbr850BodyPrefixLen = 32
)

// rbr850KeyMaterial is the constant string the device mixes into every block key.
// Only indices 4..6 are used; the leading four bytes of the window are the
// counter's little-endian bytes.
var rbr850KeyMaterial = [...]byte{'N', 't', 'g', 'r', 'B', 'a', 'k', 0}

type rbr850Header struct {
	Magic   uint32 // HW-version derived
	Len     uint32 // always rbr850FileSize
	Pad     uint16 // zero
	Cksum   uint16 // IP-checksum (BE) over the full plaintext with this slot zeroed
	Version uint32
	Tail    [8]byte // zero-filled
}

func (h *rbr850Header) marshalBinary() []byte {
	b := make([]byte, rbr850HeaderSize)
	binary.BigEndian.PutUint32(b[0:4], h.Magic)
	binary.BigEndian.PutUint32(b[4:8], h.Len)
	binary.BigEndian.PutUint16(b[8:10], h.Pad)
	binary.BigEndian.PutUint16(b[10:12], h.Cksum)
	binary.BigEndian.PutUint32(b[12:16], h.Version)
	copy(b[16:24], h.Tail[:])
	return b
}

func parseRBR850Header(b []byte) (*rbr850Header, error) {
	if len(b) < rbr850HeaderSize {
		return nil, fmt.Errorf("rbr850 header: short buffer (%d < %d)", len(b), rbr850HeaderSize)
	}
	h := &rbr850Header{
		Magic:   binary.BigEndian.Uint32(b[0:4]),
		Len:     binary.BigEndian.Uint32(b[4:8]),
		Pad:     binary.BigEndian.Uint16(b[8:10]),
		Cksum:   binary.BigEndian.Uint16(b[10:12]),
		Version: binary.BigEndian.Uint32(b[12:16]),
	}
	copy(h.Tail[:], b[16:24])
	return h, nil
}

// rbr850BlockKey derives the 8-byte DES key used to encrypt or decrypt one 8-byte
// block at the given counter value. The low-order LSB of each key byte is forced
// to zero, which matches DES parity semantics (pycryptodome and crypto/des both
// ignore parity bits).
func rbr850BlockKey(counter uint32) [rbr850BlockSize]byte {
	// 9-byte rolling window: dummy, b0, b1, b2, b3, 'B', 'a', 'k', 0
	w := [9]byte{
		0,
		byte(counter),
		byte(counter >> 8),
		byte(counter >> 16),
		byte(counter >> 24),
		rbr850KeyMaterial[4],
		rbr850KeyMaterial[5],
		rbr850KeyMaterial[6],
		rbr850KeyMaterial[7],
	}
	var key [rbr850BlockSize]byte
	for i := 0; i < rbr850BlockSize; i++ {
		key[i] = byte(((uint16(w[i]) << 8) | uint16(w[i+1])) >> uint(i) & 0xfe)
	}
	return key
}

// rbr850Cipher runs the per-block DES-ECB transform over the whole buffer.
// decrypt=true inverts the cipher. len(data) must be a multiple of rbr850BlockSize.
func rbr850Cipher(data []byte, decrypt bool) ([]byte, error) {
	if len(data)%rbr850BlockSize != 0 {
		return nil, fmt.Errorf("rbr850: buffer length %d not a multiple of %d", len(data), rbr850BlockSize)
	}
	out := make([]byte, len(data))
	counter := uint32(rbr850InitCtr)
	for off := 0; off < len(data); off += rbr850BlockSize {
		key := rbr850BlockKey(counter)
		block, err := des.NewCipher(key[:])
		if err != nil {
			return nil, fmt.Errorf("rbr850: des.NewCipher at block %d: %w", off/rbr850BlockSize, err)
		}
		if decrypt {
			block.Decrypt(out[off:off+rbr850BlockSize], data[off:off+rbr850BlockSize])
		} else {
			block.Encrypt(out[off:off+rbr850BlockSize], data[off:off+rbr850BlockSize])
		}
		counter += rbr850BlockSize
	}
	return out, nil
}

// rbr850Cksum computes the 16-bit IP checksum (one's-complement sum of 16-bit
// big-endian words, then one's-complement of the result) over the whole buffer.
// The buffer's cksum slot at [10..12] must already be zero (callers are expected
// to hold that invariant).
func rbr850Cksum(buf []byte) uint16 {
	var s uint32
	// Length is always even (rbr850FileSize is 131096), but handle the general
	// case anyway.
	i := 0
	for ; i+1 < len(buf); i += 2 {
		s += uint32(buf[i])<<8 | uint32(buf[i+1])
		s = (s & 0xffff) + (s >> 16)
	}
	if i < len(buf) {
		s += uint32(buf[i]) << 8
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

var errRBR850Cksum = errors.New("rbr850: invalid checksum")

func decryptRBR850(encryptedConfig []byte) (*Header, []byte, *Metadata, error) {
	if len(encryptedConfig) != rbr850FileSize {
		return nil, nil, nil, fmt.Errorf("rbr850: expected %d bytes, got %d", rbr850FileSize, len(encryptedConfig))
	}
	plain, err := rbr850Cipher(encryptedConfig, true)
	if err != nil {
		return nil, nil, nil, err
	}

	inner, err := parseRBR850Header(plain)
	if err != nil {
		return nil, nil, nil, err
	}
	if inner.Len != rbr850FileSize {
		return nil, nil, nil, fmt.Errorf("rbr850: header length %#x != %#x", inner.Len, rbr850FileSize)
	}

	// Verify checksum (IP-checksum self-validation: full buffer sums to 0xffff)
	var s uint32
	for i := 0; i+1 < len(plain); i += 2 {
		s += uint32(plain[i])<<8 | uint32(plain[i+1])
		s = (s & 0xffff) + (s >> 16)
	}
	if uint16(s) != 0xffff {
		return nil, nil, nil, errRBR850Cksum
	}

	h := &Header{
		Magic: inner.Magic,
		Len:   inner.Len,
		Crc:   uint32(inner.Cksum),
	}

	// Split the body into its three parts: a fixed-size firmware-internal prefix,
	// the null-terminated key=value region, and trailing 0xff NAND padding.
	// Only the middle region is returned as configBytes so ToJSON can parse it
	// into an ordered map; the prefix is preserved in Metadata and the suffix
	// is reconstructed on Encrypt from the file-size invariant.
	body := plain[rbr850HeaderSize:]
	prefix := make([]byte, rbr850BodyPrefixLen)
	copy(prefix, body[:rbr850BodyPrefixLen])

	content := body[rbr850BodyPrefixLen:]
	// Trim trailing flash padding (0xff fill) and trailing NULs so we have just
	// the null-terminated entry region.
	end := len(content)
	for end > 0 && content[end-1] == 0xff {
		end--
	}
	for end > 0 && content[end-1] == 0x00 {
		end--
	}
	configBytes := append([]byte{}, content[:end]...)
	// Re-add null padding that FromJSON would generate for the same map (one
	// NUL per entry plus up to chunkSize-1 NULs to align). This keeps
	// cfg_test.go's byte-equality check between Decrypt output and
	// FromJSON(decrypted.json) output stable.
	configBytes = append(configBytes, 0)
	for len(configBytes)%chunkSize != 0 {
		configBytes = append(configBytes, 0)
	}

	md := &Metadata{
		HeaderOffset: 0,
		StatedMagic:  inner.Magic,
		RealMagic:    inner.Magic,
		Rng:          RngRBR850,
		RawPrefix:    prefix,
	}
	return h, configBytes, md, nil
}

// encryptRBR850 produces a device-compatible .cfg from a plaintext config body
// and the device metadata. The caller supplies the header magic via
// metadata.RealMagic — typically copied from the decrypted JSON wrapper of an
// existing backup.
//
// Two input shapes are accepted:
//
//   - A full-sized body (rbr850FileSize - rbr850HeaderSize bytes). Used when
//     the caller already has the complete body, e.g. from raw-mode JSON. The
//     bytes are written verbatim.
//
//   - A short null-terminated key=value region. The firmware prefix is taken
//     from metadata.RawPrefix (falling back to zero fill) and the remainder of
//     the body is filled with 0xff to match the device's NAND-erase padding.
func encryptRBR850(configBytes []byte, md *Metadata) ([]byte, error) {
	bodySize := rbr850FileSize - rbr850HeaderSize
	inner := &rbr850Header{
		Magic:   md.RealMagic,
		Len:     rbr850FileSize,
		Version: 1,
	}
	buf := make([]byte, rbr850FileSize)
	copy(buf[:rbr850HeaderSize], inner.marshalBinary())

	body := buf[rbr850HeaderSize:]
	switch {
	case len(configBytes) == bodySize:
		copy(body, configBytes)

	case len(configBytes) < bodySize:
		// Short body: place firmware prefix, then k=v content, then 0xff fill
		if len(md.RawPrefix) > rbr850BodyPrefixLen {
			return nil, fmt.Errorf("rbr850: raw_prefix too large (%d > %d)", len(md.RawPrefix), rbr850BodyPrefixLen)
		}
		copy(body[:rbr850BodyPrefixLen], md.RawPrefix)
		contentStart := rbr850BodyPrefixLen
		if contentStart+len(configBytes) > bodySize {
			return nil, fmt.Errorf("rbr850: body too large (prefix %d + content %d > %d)",
				contentStart, len(configBytes), bodySize)
		}
		copy(body[contentStart:], configBytes)
		for i := contentStart + len(configBytes); i < bodySize; i++ {
			body[i] = 0xff
		}

	default:
		return nil, fmt.Errorf("rbr850: body length %d exceeds maximum %d", len(configBytes), bodySize)
	}

	inner.Cksum = rbr850Cksum(buf)
	binary.BigEndian.PutUint16(buf[10:12], inner.Cksum)

	return rbr850Cipher(buf, false)
}
