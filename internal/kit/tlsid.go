package kit

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
)

// TLS identity field values that are not a hash (3.1, 3.5).
const (
	TLSBehindProxyText = "behind-proxy"
	TLSNoneText        = "none"
)

type tlsMode uint8

const (
	tlsUnset tlsMode = iota
	tlsSPKI
	tlsBehindProxy
	tlsNone
)

// TLSIdentity is a TLS identity field (tls_c, tls_p): the SHA-256 of a
// leaf certificate's DER SubjectPublicKeyInfo, behind-proxy or none
// (3.5). The zero TLSIdentity is not a value: encoding it fails.
type TLSIdentity struct {
	mode tlsMode
	spki [32]byte
}

// TLSOfCert is the identity of a leaf certificate: SHA-256 over its DER
// SubjectPublicKeyInfo (cert.RawSubjectPublicKeyInfo), never over the
// whole certificate.
func TLSOfCert(cert *x509.Certificate) TLSIdentity {
	return TLSOfSPKI(cert.RawSubjectPublicKeyInfo)
}

// TLSOfSPKI is the identity of a DER SubjectPublicKeyInfo.
func TLSOfSPKI(der []byte) TLSIdentity {
	return TLSIdentity{mode: tlsSPKI, spki: sha256.Sum256(der)}
}

// TLSBehindProxy is the behind-proxy value; only a trusted proxy that
// actually forwarded the request earns it (3.5).
func TLSBehindProxy() TLSIdentity { return TLSIdentity{mode: tlsBehindProxy} }

// TLSNone is the value for plain HTTP.
func TLSNone() TLSIdentity { return TLSIdentity{mode: tlsNone} }

// SPKI gives the hash and true for a hash value.
func (t TLSIdentity) SPKI() ([32]byte, bool) { return t.spki, t.mode == tlsSPKI }

// IsBehindProxy reports the behind-proxy value.
func (t TLSIdentity) IsBehindProxy() bool { return t.mode == tlsBehindProxy }

// IsNone reports the none value.
func (t TLSIdentity) IsNone() bool { return t.mode == tlsNone }

// Equal compares two values; hashes in constant time.
func (t TLSIdentity) Equal(o TLSIdentity) bool {
	return t.mode == o.mode && subtle.ConstantTimeCompare(t.spki[:], o.spki[:]) == 1
}

// String is the hash in hex, or the text value.
func (t TLSIdentity) String() string {
	switch t.mode {
	case tlsSPKI:
		return hex.EncodeToString(t.spki[:])
	case tlsBehindProxy:
		return TLSBehindProxyText
	case tlsNone:
		return TLSNoneText
	}
	return "unset"
}

func (t TLSIdentity) field() ([]byte, error) {
	switch t.mode {
	case tlsSPKI:
		return t.spki[:], nil
	case tlsBehindProxy:
		return []byte(TLSBehindProxyText), nil
	case tlsNone:
		return []byte(TLSNoneText), nil
	}
	return nil, malformed("TLS identity not set")
}

// ParseTLSIdentity reads a TLS identity field: 32 raw bytes, or exactly
// the text behind-proxy or none.
func ParseTLSIdentity(b []byte) (TLSIdentity, error) {
	switch {
	case len(b) == 32:
		var t TLSIdentity
		t.mode = tlsSPKI
		copy(t.spki[:], b)
		return t, nil
	case string(b) == TLSBehindProxyText:
		return TLSBehindProxy(), nil
	case string(b) == TLSNoneText:
		return TLSNone(), nil
	}
	return TLSIdentity{}, malformed("a TLS identity is a 32-byte hash, behind-proxy or none")
}
