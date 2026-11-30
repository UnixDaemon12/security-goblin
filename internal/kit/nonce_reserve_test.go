package kit

import (
	"encoding/binary"
	"testing"
	"time"
)

func nonceN(i int) [16]byte {
	var n [16]byte
	binary.BigEndian.PutUint64(n[8:], uint64(i)+1)
	return n
}

func TestRevokeIntoFullCacheIsRecorded(t *testing.T) {
	c, err := NewNonceCache(DefaultNoncesPerKey)
	if err != nil {
		t.Fatal(err)
	}
	var id KeyID
	now := time.Now()
	ts := uint64(now.Unix())
	for i := 0; i < DefaultNoncesPerKey; i++ {
		if v := c.Check(id, nonceN(i), ts, now, false); v != NonceFresh {
			t.Fatalf("filling nonce %d: got %v", i, v)
		}
	}
	if v := c.Check(id, nonceN(DefaultNoncesPerKey), ts, now, false); v != NonceBusy {
		t.Fatalf("an ordinary nonce into a full cache: got %v, want NonceBusy", v)
	}
	revoke := nonceN(1 << 20)
	if v := c.Check(id, revoke, ts, now, true); v != NonceFresh {
		t.Fatalf("a revoke into a full cache: got %v, want NonceFresh", v)
	}
	if v := c.Check(id, revoke, ts, now, true); v != NonceReplay {
		t.Fatalf("a replayed revoke: got %v, want NonceReplay", v)
	}
	// Ordinary nonces stay refused while revokes use the reserve.
	if v := c.Check(id, nonceN(DefaultNoncesPerKey+1), ts, now, false); v != NonceBusy {
		t.Fatalf("an ordinary nonce into the reserve: got %v, want NonceBusy", v)
	}
}

func TestRevokeReserveIsBounded(t *testing.T) {
	c, err := NewNonceCache(DefaultNoncesPerKey)
	if err != nil {
		t.Fatal(err)
	}
	var id KeyID
	now := time.Now()
	ts := uint64(now.Unix())
	for i := 0; i < DefaultNoncesPerKey+RevokeReserve; i++ {
		c.Check(id, nonceN(i), ts, now, i >= DefaultNoncesPerKey)
	}
	if got := c.Len(id); got != DefaultNoncesPerKey+RevokeReserve {
		t.Fatalf("Len = %d, want %d", got, DefaultNoncesPerKey+RevokeReserve)
	}
	// Past the reserve a revoke still goes through, unrecorded.
	extra := nonceN(1 << 21)
	if v := c.Check(id, extra, ts, now, true); v != NonceFresh {
		t.Fatalf("a revoke past the reserve: got %v, want NonceFresh", v)
	}
	if got := c.Len(id); got != DefaultNoncesPerKey+RevokeReserve {
		t.Fatalf("Len grew past the reserve: %d", got)
	}
}
