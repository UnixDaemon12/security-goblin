package kit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"strings"
	"unicode/utf8"
)

// Body size limits (4.2): start over 2 KiB, or finish over 8 KiB, is
// refused before it is decoded. The replies are held to 8 KiB too.
const (
	MaxStartBody  = 2 << 10
	MaxFinishBody = 8 << 10
	maxReplyBody  = 8 << 10
)

// StartBody is start's body (3.2): {"v":1, "commit", "authority",
// "bundles", "gate"}.
type StartBody struct {
	Commit    [32]byte
	Authority string
	Bundles   []string
	Gate      [32]byte
}

// StartReply is start's reply: {"sid", "e_p_pub", "n_p"}.
type StartReply struct {
	Sid           [SidLen]byte
	ProviderPub   [32]byte
	ProviderNonce [PairNonceLen]byte
}

// FinishBody is finish's body (3.4): {"sid", "e_c_pub", "n_c", "box_c",
// "tag_c"}.
type FinishBody struct {
	Sid           [SidLen]byte
	ConsumerPub   [32]byte
	ConsumerNonce [PairNonceLen]byte
	Box           []byte
	Tag           [32]byte
}

// FinishReply is finish's reply: {"box_p", "tag_p"}.
type FinishReply struct {
	Box []byte
	Tag [32]byte
}

// JSONMediaType reports whether a Content-Type is application/json with
// no parameter but, at most, charset=utf-8 (4.2).
func JSONMediaType(ct string) bool {
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/json" {
		return false
	}
	switch len(params) {
	case 0:
		return true
	case 1:
		cs, ok := params["charset"]
		return ok && strings.EqualFold(cs, "utf-8")
	}
	return false
}

// Encode writes the body as compact JSON, its fields in the order above.
func (b StartBody) Encode() ([]byte, error) {
	if err := CheckAuthority(b.Authority); err != nil {
		return nil, err
	}
	if err := CheckBundles(b.Bundles); err != nil {
		return nil, err
	}
	bundles := b.Bundles
	if bundles == nil {
		bundles = []string{}
	}
	return encodeObject([]kv{{"v", 1}, {"commit", B64(b.Commit[:])}, {"authority", b.Authority},
		{"bundles", bundles}, {"gate", B64(b.Gate[:])}})
}

// Encode writes the reply as compact JSON.
func (r StartReply) Encode() ([]byte, error) {
	if err := CheckX25519(r.ProviderPub[:]); err != nil {
		return nil, err
	}
	return encodeObject([]kv{{"sid", B64(r.Sid[:])}, {"e_p_pub", B64(r.ProviderPub[:])}, {"n_p", B64(r.ProviderNonce[:])}})
}

// Encode writes the body as compact JSON.
func (b FinishBody) Encode() ([]byte, error) {
	if len(b.Box) != BoxLen {
		return nil, malformed("a box is 1040 bytes")
	}
	if err := CheckX25519(b.ConsumerPub[:]); err != nil {
		return nil, err
	}
	return encodeObject([]kv{{"sid", B64(b.Sid[:])}, {"e_c_pub", B64(b.ConsumerPub[:])}, {"n_c", B64(b.ConsumerNonce[:])},
		{"box_c", B64(b.Box)}, {"tag_c", B64(b.Tag[:])}})
}

// Encode writes the reply as compact JSON.
func (r FinishReply) Encode() ([]byte, error) {
	if len(r.Box) != BoxLen {
		return nil, malformed("a box is 1040 bytes")
	}
	return encodeObject([]kv{{"box_p", B64(r.Box)}, {"tag_p", B64(r.Tag[:])}})
}

type kv struct {
	k string
	v any
}

func encodeObject(fields []kv) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(f.k)
		v, err := json.Marshal(f.v)
		if err != nil {
			return nil, malformed("cannot encode a body")
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// DecodeStart reads start's body strictly (3.1, 3.2): at most 2 KiB of
// UTF-8 JSON, one object with exactly the five fields, none twice and no
// other; v the number 1; commit and gate canonical base64url of 32 bytes;
// the authority normalised; the bundles well formed and already sorted.
func DecodeStart(raw []byte) (StartBody, error) {
	var b StartBody
	if len(raw) > MaxStartBody {
		return b, malformed("start body over 2 KiB")
	}
	err := decodeObject(raw, map[string]func(*json.Decoder) error{
		"v":         versionField,
		"commit":    b64Field(b.Commit[:]),
		"gate":      b64Field(b.Gate[:]),
		"authority": stringField(&b.Authority),
		"bundles":   bundlesField(&b.Bundles),
	})
	if err != nil {
		return StartBody{}, err
	}
	if err := CheckAuthority(b.Authority); err != nil {
		return StartBody{}, err
	}
	if err := CheckBundles(b.Bundles); err != nil {
		return StartBody{}, err
	}
	return b, nil
}

// DecodeStartReply reads start's reply strictly.
func DecodeStartReply(raw []byte) (StartReply, error) {
	var r StartReply
	if len(raw) > maxReplyBody {
		return r, malformed("reply over 8 KiB")
	}
	err := decodeObject(raw, map[string]func(*json.Decoder) error{
		"sid": b64Field(r.Sid[:]), "e_p_pub": b64Field(r.ProviderPub[:]), "n_p": b64Field(r.ProviderNonce[:]),
	})
	if err == nil {
		err = CheckX25519(r.ProviderPub[:])
	}
	if err != nil {
		return StartReply{}, err
	}
	return r, nil
}

// DecodeFinish reads finish's body strictly: at most 8 KiB, the five
// fields, box_c exactly 1040 bytes.
func DecodeFinish(raw []byte) (FinishBody, error) {
	var b FinishBody
	if len(raw) > MaxFinishBody {
		return b, malformed("finish body over 8 KiB")
	}
	b.Box = make([]byte, BoxLen)
	err := decodeObject(raw, map[string]func(*json.Decoder) error{
		"sid": b64Field(b.Sid[:]), "e_c_pub": b64Field(b.ConsumerPub[:]), "n_c": b64Field(b.ConsumerNonce[:]),
		"box_c": b64Field(b.Box), "tag_c": b64Field(b.Tag[:]),
	})
	if err == nil {
		err = CheckX25519(b.ConsumerPub[:])
	}
	if err != nil {
		return FinishBody{}, err
	}
	return b, nil
}

// DecodeFinishReply reads finish's reply strictly.
func DecodeFinishReply(raw []byte) (FinishReply, error) {
	var r FinishReply
	if len(raw) > maxReplyBody {
		return r, malformed("reply over 8 KiB")
	}
	r.Box = make([]byte, BoxLen)
	if err := decodeObject(raw, map[string]func(*json.Decoder) error{"box_p": b64Field(r.Box), "tag_p": b64Field(r.Tag[:])}); err != nil {
		return FinishReply{}, err
	}
	return r, nil
}

// versionField reads v: the JSON number 1, written as 1.
func versionField(d *json.Decoder) error {
	t, err := d.Token()
	if n, ok := t.(json.Number); err != nil || !ok || n != "1" {
		return malformed("v is not 1")
	}
	return nil
}

// bundlesField reads the bundles array: up to 16 strings, whose shape
// CheckBundles checks after.
func bundlesField(dst *[]string) func(*json.Decoder) error {
	return func(d *json.Decoder) error {
		if t, err := d.Token(); err != nil || t != json.Delim('[') {
			return malformed("bundles is not an array")
		}
		*dst = []string{}
		for d.More() {
			t, err := d.Token()
			s, ok := t.(string)
			if err != nil || !ok || len(*dst) >= MaxBundles {
				return malformed("bundles holds something other than up to 16 names")
			}
			*dst = append(*dst, s)
		}
		if t, err := d.Token(); err != nil || t != json.Delim(']') {
			return malformed("bundles is not an array")
		}
		return nil
	}
}

func b64Field(dst []byte) func(*json.Decoder) error {
	return func(d *json.Decoder) error {
		t, err := d.Token()
		s, ok := t.(string)
		if err != nil || !ok {
			return malformed("a binary field is not a string")
		}
		return parseB64Into(dst, s)
	}
}

func stringField(dst *string) func(*json.Decoder) error {
	return func(d *json.Decoder) error {
		t, err := d.Token()
		s, ok := t.(string)
		if err != nil || !ok {
			return malformed("a text field is not a string")
		}
		*dst = s
		return nil
	}
}

var errNotObject = malformed("body not a JSON object")

// decodeObject reads raw as exactly one JSON object whose keys are exactly
// those of fields, each once, and nothing after it but white space. Each
// value is read by its field's function. Invalid UTF-8 is refused before
// decoding (encoding/json would replace it silently).
func decodeObject(raw []byte, fields map[string]func(*json.Decoder) error) error {
	if !utf8.Valid(raw) {
		return malformed("body not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errNotObject
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return errNotObject
		}
		f := fields[k]
		if f == nil || seen[k] {
			return malformed("unknown or repeated field")
		}
		seen[k] = true
		if err := f(d); err != nil {
			return err
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return errNotObject
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return malformed("bytes after the JSON object")
	}
	if len(seen) != len(fields) {
		return malformed("a field is missing")
	}
	return nil
}
