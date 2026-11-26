package provider

import (
	"io"
	"net/http"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// The fixed answers. Every refusal is one of them, byte for byte, whatever
// caused it: no answer echoes the request or names why. Every suite
// answer carries Cache-Control: no-store (6.3), and none is ever a 3xx,
// 304 or 206, or carries Content-Encoding.
const (
	// unknownBody is the unknown-path answer's body: net/http's NotFound
	// text, as Queue Goblin's exact router answers any path it does not have.
	unknownBody = "404 page not found\n"
	// unsignedBody is the identical unsigned 401 (6.2).
	unsignedBody = "401 unauthorized\n"
	// failedBody is finish's one generic failure on a live session (3.4).
	failedBody = "pairing failed\n"
)

func plainHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

// writeUnknown is the unknown-path answer (4.1): the exact bytes of a
// random canonical path under /api/suite/v1/.
func writeUnknown(w http.ResponseWriter) {
	plainHeaders(w)
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, unknownBody)
}

// writeUnsigned is the identical unsigned 401 (4.1 step 2, 6.2 checks 1
// to 4).
func writeUnsigned(w http.ResponseWriter) {
	plainHeaders(w)
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, unsignedBody)
}

// writeFailed is finish's generic failure (3.4).
func writeFailed(w http.ResponseWriter) {
	plainHeaders(w)
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, failedBody)
}

// writeJSON is a pairing reply (3.2, 3.4).
func writeJSON(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// writeSealed is a signed, sealed answer (6.3).
func writeSealed(w http.ResponseWriter, header string, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", kit.SealedContentType)
	h.Set(kit.ResponseHeader, header)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
