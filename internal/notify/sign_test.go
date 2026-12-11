package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testSecret   = []byte("0123456789abcdef0123456789abcdef")
	testBody     = []byte(`{"api":"v1","type":"test"}`)
	testDelivery = "3f2a9c0b7d1e4a5f8b6c2d0e9f1a3b4c"
	testNow      = time.Unix(1_800_000_000, 0)
)

const testTolerance = 5 * time.Minute

func mustSignDelivery(t *testing.T, ts int64, delivery string, body []byte) string {
	t.Helper()
	h, err := SignDelivery(testSecret, ts, delivery, body)
	if err != nil {
		t.Fatalf("SignDelivery: %v", err)
	}
	return h
}

func TestSignDeliveryFormat(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	parts := strings.Split(h, ",")
	if len(parts) != 3 || parts[0] != "t="+strconv.FormatInt(testNow.Unix(), 10) ||
		!strings.HasPrefix(parts[1], "v1=") || !strings.HasPrefix(parts[2], "v2=") ||
		len(parts[1]) != 3+64 || len(parts[2]) != 3+64 {
		t.Fatalf("unexpected header %q", h)
	}
	// v1 is unchanged from the legacy Sign output.
	if legacy := Sign(testSecret, testNow.Unix(), testBody); !strings.HasPrefix(h, legacy+",") {
		t.Fatalf("v1 differs from Sign: %q vs %q", h, legacy)
	}
	if len(h) > MaxSignatureHeader {
		t.Fatalf("header %d bytes exceeds cap %d", len(h), MaxSignatureHeader)
	}
	// Longest timestamp and id still fit under the cap.
	long := mustSignDelivery(t, -1<<63, strings.Repeat("a", MaxDeliveryID), testBody)
	if len(long) > MaxSignatureHeader {
		t.Fatalf("longest header %d bytes exceeds cap %d", len(long), MaxSignatureHeader)
	}
}

func TestVerifyDeliveryV2(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	if err := VerifyDelivery(testSecret, h, testDelivery, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("valid v2 rejected: %v", err)
	}
}

func TestVerifyDeliveryOtherIDFails(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	other := "00000000000000000000000000000000"
	if err := VerifyDelivery(testSecret, h, other, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("replay under new id: got %v, want ErrSignature", err)
	}
}

func TestVerifyDeliveryTamperedBodyFails(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	bad := []byte(`{"api":"v1","type":"tEst"}`)
	if err := VerifyDelivery(testSecret, h, testDelivery, bad, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered body: got %v", err)
	}
	if err := VerifyDelivery([]byte("another-secret-another-secret-xx"), h, testDelivery, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong secret: got %v", err)
	}
}

func TestVerifyDeliveryStaleTimestamp(t *testing.T) {
	for _, skew := range []time.Duration{testTolerance + time.Second, -(testTolerance + time.Second)} {
		h := mustSignDelivery(t, testNow.Add(-skew).Unix(), testDelivery, testBody)
		if err := VerifyDelivery(testSecret, h, testDelivery, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
			t.Fatalf("skew %v: got %v", skew, err)
		}
	}
	// At the edge of the window it is still accepted.
	h := mustSignDelivery(t, testNow.Add(-testTolerance).Unix(), testDelivery, testBody)
	if err := VerifyDelivery(testSecret, h, testDelivery, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("edge of window: %v", err)
	}
}

func TestVerifyDeliveryLegacyV1(t *testing.T) {
	h := Sign(testSecret, testNow.Unix(), testBody)
	// VerifyDelivery never accepts a v1-only header: v1 does not bind the
	// delivery id.
	if err := VerifyDelivery(testSecret, h, testDelivery, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("v1-only: got %v, want ErrSignature", err)
	}
	// The legacy Verify still accepts v1-only headers and new headers.
	if err := Verify(testSecret, h, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("Verify v1-only: %v", err)
	}
	if err := Verify(testSecret, mustSignDelivery(t, testNow.Unix(), testDelivery, testBody), testBody, testNow, testTolerance); err != nil {
		t.Fatalf("Verify on v1+v2 header: %v", err)
	}
	if err := Verify(testSecret, h, []byte("x"), testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify tampered: got %v", err)
	}
}

// Stripping v2 from a captured header leaves a valid v1-only header; it must
// not verify, under the original id or a new one.
func TestVerifyDeliveryStrippedV2Fails(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	stripped := h[:strings.Index(h, ",v2=")]
	if err := Verify(testSecret, stripped, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("stripped header should still hold a valid v1: %v", err)
	}
	for _, id := range []string{testDelivery, "00000000000000000000000000000000"} {
		if err := VerifyDelivery(testSecret, stripped, id, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
			t.Fatalf("stripped v2, id %q: got %v, want ErrSignature", id, err)
		}
	}
}

// A v2 MAC must not pass as a v1 MAC over "<delivery>.<body>" to a receiver
// that still accepts v1.
func TestV2NotUsableAsV1(t *testing.T) {
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	v2 := h[strings.LastIndex(h, "v2=")+3:]
	forged := "t=" + strconv.FormatInt(testNow.Unix(), 10) + ",v1=" + v2
	body := append([]byte(testDelivery+"."), testBody...)
	if err := VerifyDelivery(testSecret, forged, testDelivery, body, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("cross-version forgery accepted: %v", err)
	}
	if err := Verify(testSecret, forged, body, testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("cross-version forgery accepted by Verify: %v", err)
	}
}

func TestVerifyDeliveryMalformedHeaders(t *testing.T) {
	good := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	ts := "t=" + strconv.FormatInt(testNow.Unix(), 10)
	f := strings.Split(good, ",")
	v1, v2 := f[1], f[2]
	cases := map[string]string{
		"empty":            "",
		"missing t":        v1 + "," + v2,
		"only t":           ts,
		"duplicate t":      ts + "," + ts + "," + v2,
		"duplicate v2":     ts + "," + v2 + "," + v2,
		"duplicate v1":     ts + "," + v1 + "," + v1 + "," + v2,
		"two different v2": ts + "," + v2 + ",v2=" + strings.Repeat("0", 64),
		"non-canonical t":  "t=0" + strconv.FormatInt(testNow.Unix(), 10) + "," + v2,
		"plus t":           "t=+" + strconv.FormatInt(testNow.Unix(), 10) + "," + v2,
		"bad hex v2":       ts + ",v2=" + strings.Repeat("z", 64),
		"short v2":         ts + ",v2=" + strings.Repeat("0", 62),
		"field without =":  good + ",junk",
		"empty key":        good + ",=x",
		"trailing comma":   good + ",",
		"spaces":           strings.ReplaceAll(good, ",", ", "),
		"oversized":        good + ",x=" + strings.Repeat("a", MaxSignatureHeader),
		"too many fields":  good + ",a=1,b=2,c=3,d=4,e=5,f=6",
	}
	for name, h := range cases {
		if err := VerifyDelivery(testSecret, h, testDelivery, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: VerifyDelivery got %v, want ErrSignature", name, err)
		}
		if err := Verify(testSecret, h, testBody, testNow, testTolerance); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: Verify got %v, want ErrSignature", name, err)
		}
	}
	// An unknown field is ignored (room for a later version).
	if err := VerifyDelivery(testSecret, good+",v9=abc", testDelivery, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("unknown field: %v", err)
	}
	// Field order does not matter.
	if err := VerifyDelivery(testSecret, v2+","+ts+","+v1, testDelivery, testBody, testNow, testTolerance); err != nil {
		t.Fatalf("reordered fields: %v", err)
	}
}

func TestDeliveryIDValidation(t *testing.T) {
	valid := []string{testDelivery, "a", "A-b_9", strings.Repeat("f", MaxDeliveryID), "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"}
	for _, id := range valid {
		if !ValidDeliveryID(id) {
			t.Errorf("ValidDeliveryID(%q) = false", id)
		}
	}
	invalid := []string{"", "a.b", "a,b", "a=b", "a b", "a\tb", "a\nb", "a\rb", "a\x00b", "a\x7fb", "é", "ab ",
		strings.Repeat("f", MaxDeliveryID+1)}
	h := mustSignDelivery(t, testNow.Unix(), testDelivery, testBody)
	for _, id := range invalid {
		if ValidDeliveryID(id) {
			t.Errorf("ValidDeliveryID(%q) = true", id)
		}
		if _, err := SignDelivery(testSecret, testNow.Unix(), id, testBody); !errors.Is(err, ErrDeliveryID) {
			t.Errorf("SignDelivery(%q): got %v, want ErrDeliveryID", id, err)
		}
		if err := VerifyDelivery(testSecret, h, id, testBody, testNow, testTolerance); !errors.Is(err, ErrDeliveryID) {
			t.Errorf("VerifyDelivery(%q): got %v, want ErrDeliveryID", id, err)
		}
	}
}

// Every delivery id the notifier generates must be signable.
func TestGeneratedDeliveryIDsAreValid(t *testing.T) {
	for _, id := range []string{
		deliveryID("lineage", "1"),
		deliveryID("", "summary", "a", "b", "3"),
		deliveryID("lin", "health", "nonce", "7", "full"),
	} {
		if !ValidDeliveryID(id) {
			t.Fatalf("generated id %q is not valid", id)
		}
	}
}

// post signs v2 over the same delivery id it sends in X-SG-Delivery.
func TestPostSignsDeliveryID(t *testing.T) {
	type got struct{ sig, delivery, body string }
	ch := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.Header.Get(HeaderSignature), r.Header.Get(HeaderDelivery), string(b)}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	n := &Notifier{now: func() time.Time { return testNow }, clients: [2]*http.Client{srv.Client(), srv.Client()}}
	tg := target{u: u, format: FormatJSON, secret: testSecret}
	m := message{Type: TypeTest, Body: testBody, ContentType: "application/json"}
	if err := n.post(context.Background(), tg, m, testDelivery); err != nil {
		t.Fatalf("post: %v", err)
	}
	g := <-ch
	if g.delivery != testDelivery || g.body != string(testBody) {
		t.Fatalf("unexpected request: %+v", g)
	}
	if err := VerifyDelivery(testSecret, g.sig, g.delivery, []byte(g.body), testNow, testTolerance); err != nil {
		t.Fatalf("receiver check of sent request: %v (header %q)", err, g.sig)
	}
	if err := VerifyDelivery(testSecret, g.sig, "fresh-id", []byte(g.body), testNow, testTolerance); !errors.Is(err, ErrSignature) {
		t.Fatalf("resent under a fresh id: got %v", err)
	}
}

// post refuses an id it cannot sign, without sending anything.
func TestPostRefusesInvalidDeliveryID(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	n := &Notifier{now: func() time.Time { return testNow }, clients: [2]*http.Client{srv.Client(), srv.Client()}}
	tg := target{u: u, format: FormatJSON, secret: testSecret}
	m := message{Type: TypeTest, Body: testBody, ContentType: "application/json"}
	if err := n.post(context.Background(), tg, m, "bad.id"); err == nil {
		t.Fatal("post accepted an invalid delivery id")
	}
	if hits.Load() != 0 {
		t.Fatal("request sent despite invalid delivery id")
	}
}
