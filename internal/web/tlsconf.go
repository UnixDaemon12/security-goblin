package web

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxPEMFile bounds certificate and key files.
const maxPEMFile = 1 << 20

// CertReloader serves a certificate and key from files and reloads them when
// either file changes (checked at most every CheckEvery on a handshake). A
// failed reload keeps the previous pair and is logged once per change.
//
// Not guaranteed: a reload that happens between the two files being replaced
// may see a mismatched pair; it is refused and retried on the next check.
type CertReloader struct {
	certFile, keyFile string
	CheckEvery        time.Duration
	Now               func() time.Time
	log               *slog.Logger

	mu        sync.Mutex
	cert      *tls.Certificate
	stamp     [2]fileStamp
	lastCheck time.Time
	failed    [2]fileStamp
}

type fileStamp struct {
	mod  time.Time
	size int64
	ino  uint64
}

// NewCertReloader loads the pair once; it fails when the pair does not load.
func NewCertReloader(certFile, keyFile string, logger *slog.Logger) (*CertReloader, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	c := &CertReloader{certFile: certFile, keyFile: keyFile, CheckEvery: 10 * time.Second, Now: time.Now, log: logger}
	cert, stamp, err := loadPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	c.cert, c.stamp, c.lastCheck = cert, stamp, c.Now()
	return c, nil
}

func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	st := fileStamp{mod: fi.ModTime(), size: fi.Size()}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.ino = uint64(sys.Ino)
	}
	return st, nil
}

func readPEM(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("cannot open a TLS file")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxPEMFile {
		return nil, errors.New("a TLS file is not a regular file of at most 1 MiB")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPEMFile+1))
	if err != nil || len(b) > maxPEMFile {
		return nil, errors.New("cannot read a TLS file")
	}
	return b, nil
}

func loadPair(certFile, keyFile string) (*tls.Certificate, [2]fileStamp, error) {
	var stamp [2]fileStamp
	var err error
	if stamp[0], err = stampOf(certFile); err != nil {
		return nil, stamp, errors.New("cannot read the TLS certificate file")
	}
	if stamp[1], err = stampOf(keyFile); err != nil {
		return nil, stamp, errors.New("cannot read the TLS key file")
	}
	certPEM, err := readPEM(certFile)
	if err != nil {
		return nil, stamp, errors.New("TLS certificate file: " + err.Error())
	}
	keyPEM, err := readPEM(keyFile)
	if err != nil {
		return nil, stamp, errors.New("TLS key file: " + err.Error())
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, stamp, pairError(certPEM, keyPEM)
	}
	return &cert, stamp, nil
}

// pairError names why a certificate and key that tls.X509KeyPair refused
// do not load, in fixed words only: never file contents, paths or the
// parser's own text (RCF-8).
func pairError(certPEM, keyPEM []byte) error {
	var leaf []byte
	for rest := certPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			leaf = b.Bytes
			break
		}
	}
	if leaf == nil {
		return errors.New("the TLS certificate file holds no PEM CERTIFICATE block")
	}
	if _, err := x509.ParseCertificate(leaf); err != nil {
		return errors.New("the TLS certificate does not parse")
	}
	var key *pem.Block
	for rest := keyPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "PRIVATE KEY" || strings.HasSuffix(b.Type, " PRIVATE KEY") {
			key = b
			break
		}
	}
	if key == nil {
		return errors.New("the TLS key file holds no PEM PRIVATE KEY block")
	}
	defer clear(key.Bytes)
	if key.Headers["Proc-Type"] != "" || key.Type == "ENCRYPTED PRIVATE KEY" {
		return errors.New("the TLS private key is encrypted; give an unencrypted key file readable only by the service user")
	}
	if !keyParses(key.Bytes) {
		return errors.New("the TLS private key does not parse: use an unencrypted PKCS#8, PKCS#1 (RSA) or SEC 1 (EC, named curve) key")
	}
	return errors.New("the TLS certificate and private key do not match")
}

// keyParses reports whether der is a private key Go reads.
func keyParses(der []byte) bool {
	if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return true
	}
	if _, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return true
	}
	_, err := x509.ParseECPrivateKey(der)
	return err == nil
}

// GetCertificate is for tls.Config.GetCertificate.
func (c *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	if now.Sub(c.lastCheck) < c.CheckEvery {
		return c.cert, nil
	}
	c.lastCheck = now
	s0, err0 := stampOf(c.certFile)
	s1, err1 := stampOf(c.keyFile)
	if err0 != nil || err1 != nil || [2]fileStamp{s0, s1} == c.stamp {
		return c.cert, nil
	}
	cert, stamp, err := loadPair(c.certFile, c.keyFile)
	if err != nil {
		if c.failed != [2]fileStamp{s0, s1} {
			c.failed = [2]fileStamp{s0, s1}
			c.log.Error("reloading the TLS certificate failed; the previous one stays in use", "cause", err.Error())
		}
		return c.cert, nil
	}
	c.cert, c.stamp = cert, stamp
	c.log.Info("reloaded the TLS certificate")
	return c.cert, nil
}

// TLSConfig is the server TLS configuration: TLS 1.2 minimum, Go's default
// (AEAD, forward-secret) cipher suites, certificates from c.
func TLSConfig(c *CertReloader) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.GetCertificate}
}

// NewHTTPServer returns an http.Server with Queue Goblin's timeouts: 5 s to
// read headers, 15 s to read a request, 90 s to write, 60 s idle, 16 KiB of
// headers. tlsConfig may be nil for plain HTTP.
func NewHTTPServer(addr string, h http.Handler, tlsConfig *tls.Config, logger *slog.Logger) *http.Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &http.Server{Addr: addr, Handler: h, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn)}
}
