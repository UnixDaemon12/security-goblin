package web

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Form limits.
const (
	maxFormFields = 64
	maxFormKey    = 64
	maxFormValue  = 8 << 10
)

// Form errors. They never hold request data.
var (
	ErrFormTooLarge = errors.New("form too large")
	ErrFormType     = errors.New("form content type not accepted")
	ErrFormSyntax   = errors.New("form not readable")
)

// ReadForm reads an application/x-www-form-urlencoded body of at most the
// request's body limit (http.MaxBytesReader set by the router). A request
// with no body and no Content-Type gives an empty form (a script sending only
// X-CSRF-Token). Multipart and other types are refused: there are no
// uploads.
func ReadForm(r *http.Request) (map[string][]string, error) {
	ct := r.Header.Get("Content-Type")
	if r.Body == nil || r.Body == http.NoBody {
		if ct == "" {
			return map[string][]string{}, nil
		}
		return ParseFormBody(ct, nil)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, DefaultBodyLimit*256+1))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, ErrFormTooLarge
		}
		return nil, ErrFormSyntax
	}
	if len(b) == 0 && ct == "" {
		return map[string][]string{}, nil
	}
	return ParseFormBody(ct, b)
}

// ParseFormBody parses a urlencoded body strictly: the content type must be
// application/x-www-form-urlencoded (an optional charset must be utf-8), at
// most 64 fields, keys of 1..64 bytes, values of at most 8 KiB, all valid
// UTF-8 with no NUL, and no ";" separators or bad escapes.
func ParseFormBody(contentType string, body []byte) (map[string][]string, error) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, ErrFormType
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return nil, ErrFormType
		}
	}
	if len(body) > DefaultBodyLimit*256 {
		return nil, ErrFormTooLarge
	}
	if strings.Count(string(body), "&")+1 > maxFormFields {
		return nil, ErrFormSyntax
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, ErrFormSyntax
	}
	n := 0
	for k, vs := range vals {
		if len(k) < 1 || len(k) > maxFormKey || !utf8.ValidString(k) || strings.ContainsRune(k, 0) {
			return nil, ErrFormSyntax
		}
		for _, v := range vs {
			n++
			if len(v) > maxFormValue || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
				return nil, ErrFormSyntax
			}
		}
	}
	if n > maxFormFields {
		return nil, ErrFormSyntax
	}
	return vals, nil
}

// single returns the field's only value; a field sent twice gives ("", false)
// so a duplicated parameter cannot pick which copy a check sees.
func single(form map[string][]string, key string) (string, bool) {
	v := form[key]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}
