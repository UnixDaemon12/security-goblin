package provider

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/UnixDaemon12/security-goblin/internal/kit"
)

// Pair states (6.2's route rules, 6.4 to 6.7, 3.7).
const (
	stateAwaiting = "awaiting" // allowed, awaiting first use
	stateActive   = "active"   // confirmed by a first signed request
	stateFrozen   = "frozen"   // a rollback, a theft or a rotation conflict
	stateDormant  = "dormant"  // no accepted request for 90 days
	stateReplaced = "replaced" // retired by a re-pair's Replace
	stateRePair   = "re-pair"  // did not follow this tool's rotation in time
	stateRevoked  = "revoked"  // tombstoned: permanent
	// stateHeld: restored from a backup (the database lineage changed);
	// refused like dormant until an admin confirms it (Resume) or pairs
	// again (RC-SUITE-1).
	stateHeld = "held"
)

// record is one pair record where this tool is the provider.
type record struct {
	pair        kit.PairID
	state       string
	allowed     time.Time
	name        string
	software    string
	version     string
	tls         kit.TLSIdentity
	consumer    kit.PublicKey   // the consumer's current identity key
	prev        kit.PublicKey   // its previous key, during a rotation overlap
	prevUntil   time.Time       // zero: no overlap
	past        []kit.PublicKey // every key the record has had, current included
	epochC      uint64
	epochP      uint64
	grants      []kit.BundleVersion
	onlyFrom    []netip.Prefix
	peerGen     uint64 // the highest consumer generation seen (6.7)
	peerGenAt   uint64 // the timestamp of the request that carried it
	lastSeen    time.Time
	rotation    []byte    // the last consumer rotation applied (attached frame)
	attached    []byte    // this tool's rotation statement for the record (6.5)
	providerOld kit.KeyID // the provider key the consumer may still address
	hasOld      bool
	replacedBy  kit.KeyID // the new pairing's consumer key, for replaced
	ended       time.Time // tombstoned, replaced or frozen at

	// In memory only.
	seenSaved  time.Time // lastSeen as last written
	frozeNow   bool      // frozen by this request's generation check: answer backwards
	addrWarned bool      // Needs you raised for a request from outside the list
}

func (r *record) inOverlap(now time.Time) bool {
	return !r.prevUntil.IsZero() && now.Before(r.prevUntil)
}

// holds reports whether pub is the record's current key, or its previous
// key during an overlap.
func (r *record) holds(id kit.KeyID, now time.Time) bool {
	if r.consumer.ID().Equal(id) {
		return true
	}
	return r.inOverlap(now) && r.prev.ID().Equal(id)
}

// had reports whether the record ever had the key.
func (r *record) had(id kit.KeyID) bool {
	for _, k := range r.past {
		if k.ID().Equal(id) {
			return true
		}
	}
	return false
}

// disk is the records file's plaintext: version 1, strict JSON.
type disk struct {
	V          int          `json:"v"`
	Generation uint64       `json:"generation"`
	Identity   diskSealed   `json:"identity"`
	Old        []diskOld    `json:"old"`
	Records    []diskRecord `json:"records"`
}

type diskSealed struct {
	ID   string `json:"id"`
	Blob string `json:"blob"`
}

type diskOld struct {
	ID    string `json:"id"`
	Blob  string `json:"blob"`
	Until int64  `json:"until"`
	Why   string `json:"why"`
}

// diskRecord is one record on disk. Keys, pair IDs and statements are
// base64url; times are Unix seconds; the TLS identity is its text form.
type diskRecord struct {
	Pair        string   `json:"pair"`
	State       string   `json:"state"`
	Allowed     int64    `json:"allowed"`
	Name        string   `json:"name"`
	Software    string   `json:"software"`
	Version     string   `json:"version"`
	TLS         string   `json:"tls"`
	Consumer    string   `json:"consumer"`
	Prev        string   `json:"prev"`
	PrevUntil   int64    `json:"prev_until"`
	Past        []string `json:"past"`
	EpochC      uint64   `json:"epoch_c"`
	EpochP      uint64   `json:"epoch_p"`
	Grants      string   `json:"grants"`
	OnlyFrom    []string `json:"only_from"`
	PeerGen     uint64   `json:"peer_gen"`
	PeerGenAt   uint64   `json:"peer_gen_at"`
	LastSeen    int64    `json:"last_seen"`
	Rotation    string   `json:"rotation"`
	Attached    string   `json:"attached"`
	ProviderOld string   `json:"provider_old"`
	ReplacedBy  string   `json:"replaced_by"`
	Ended       int64    `json:"ended"`
}

var knownStates = map[string]bool{stateAwaiting: true, stateActive: true, stateFrozen: true, stateDormant: true,
	stateReplaced: true, stateRePair: true, stateRevoked: true, stateHeld: true}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

func (r *record) disk() diskRecord {
	d := diskRecord{Pair: kit.B64(r.pair[:]), State: r.state, Allowed: unix(r.allowed), Name: r.name, Software: r.software,
		Version: r.version, TLS: tlsText(r.tls), Consumer: kit.B64(r.consumer[:]), PrevUntil: unix(r.prevUntil),
		Past: []string{}, EpochC: r.epochC, EpochP: r.epochP, OnlyFrom: []string{}, PeerGen: r.peerGen, PeerGenAt: r.peerGenAt,
		LastSeen: unix(r.lastSeen), Rotation: kit.B64(r.rotation), Attached: kit.B64(r.attached), Ended: unix(r.ended)}
	if !r.prevUntil.IsZero() {
		d.Prev = kit.B64(r.prev[:])
	}
	for _, k := range r.past {
		d.Past = append(d.Past, kit.B64(k[:]))
	}
	d.Grants, _ = kit.JoinBundleVersions(r.grants)
	for _, o := range r.onlyFrom {
		d.OnlyFrom = append(d.OnlyFrom, o.String())
	}
	if r.hasOld {
		d.ProviderOld = kit.B64(r.providerOld[:])
	}
	if r.state == stateReplaced {
		d.ReplacedBy = kit.B64(r.replacedBy[:])
	}
	return d
}

// tlsText is a TLS identity's text form: the hash in base64url, or the
// text value.
func tlsText(t kit.TLSIdentity) string {
	if h, ok := t.SPKI(); ok {
		return kit.B64(h[:])
	}
	return t.String()
}

func parseTLSText(s string) (kit.TLSIdentity, error) {
	switch s {
	case kit.TLSBehindProxyText, kit.TLSNoneText:
		return kit.ParseTLSIdentity([]byte(s))
	}
	b, err := kit.ParseB64(s)
	if err != nil || len(b) != 32 {
		return kit.TLSIdentity{}, ErrRecords
	}
	return kit.ParseTLSIdentity(b)
}

func parseKey(s string) (kit.PublicKey, error) {
	b, err := kit.ParseB64(s)
	if err != nil {
		return kit.PublicKey{}, ErrRecords
	}
	k, err := kit.ParsePublicKey(b)
	if err != nil {
		return kit.PublicKey{}, ErrRecords
	}
	return k, nil
}

func parseID16(s string) ([16]byte, error) {
	var out [16]byte
	b, err := kit.ParseB64(s)
	if err != nil || len(b) != 16 {
		return out, ErrRecords
	}
	copy(out[:], b)
	return out, nil
}

// fromDisk checks every field of a record read back; anything out of
// shape fails the whole load (fail closed).
func fromDisk(d diskRecord) (*record, error) {
	r := &record{state: d.State, allowed: fromUnix(d.Allowed), name: d.Name, software: d.Software, version: d.Version,
		prevUntil: fromUnix(d.PrevUntil), epochC: d.EpochC, epochP: d.EpochP, peerGen: d.PeerGen, peerGenAt: d.PeerGenAt,
		lastSeen: fromUnix(d.LastSeen), ended: fromUnix(d.Ended)}
	var err error
	if r.pair, err = parseID16(d.Pair); err != nil {
		return nil, err
	}
	if !knownStates[d.State] || d.EpochC < 1 || d.EpochP < 1 || d.EpochC > kit.MaxNumber || d.EpochP > kit.MaxNumber ||
		!printable(d.Name, kit.MaxName) || !printable(d.Software, kit.MaxSoftware) || !printable(d.Version, kit.MaxSoftware) {
		return nil, ErrRecords
	}
	if r.tls, err = parseTLSText(d.TLS); err != nil {
		return nil, ErrRecords
	}
	if r.consumer, err = parseKey(d.Consumer); err != nil {
		return nil, err
	}
	if d.Prev != "" {
		if r.prev, err = parseKey(d.Prev); err != nil {
			return nil, err
		}
	} else if d.PrevUntil != 0 {
		return nil, ErrRecords
	}
	for _, p := range d.Past {
		k, err := parseKey(p)
		if err != nil {
			return nil, err
		}
		r.past = append(r.past, k)
	}
	if !r.had(r.consumer.ID()) {
		return nil, ErrRecords
	}
	if r.grants, err = kit.ParseBundleVersions(d.Grants); err != nil {
		return nil, ErrRecords
	}
	for _, o := range d.OnlyFrom {
		pf, err := parseOnlyFrom(o)
		if err != nil {
			return nil, ErrRecords
		}
		r.onlyFrom = append(r.onlyFrom, pf)
	}
	if r.rotation, err = kit.ParseB64(d.Rotation); err != nil {
		return nil, ErrRecords
	}
	if r.attached, err = kit.ParseB64(d.Attached); err != nil {
		return nil, ErrRecords
	}
	if len(r.rotation) == 0 {
		r.rotation = nil
	}
	if len(r.attached) == 0 {
		r.attached = nil
	} else if _, _, _, err := kit.ParseAttached(r.attached); err != nil {
		return nil, ErrRecords
	}
	if d.ProviderOld != "" {
		id, err := parseID16(d.ProviderOld)
		if err != nil {
			return nil, err
		}
		r.providerOld, r.hasOld = id, true
	}
	if d.ReplacedBy != "" {
		id, err := parseID16(d.ReplacedBy)
		if err != nil {
			return nil, err
		}
		r.replacedBy = id
	}
	return r, nil
}

// load reads the records, or starts empty with a new identity key.
func (st *state) load() error {
	plain, err := st.cfg.Store.Load()
	if err != nil {
		return err
	}
	if plain == nil {
		st.id = kit.NewIdentity()
		if err := st.save(); err != nil {
			return err
		}
		return st.markLineage()
	}
	if err := st.decode(plain); err != nil {
		return err
	}
	return st.holdIfRestored()
}

// RestoreChecker is optional on Records (pairstore.Store has it): it tells
// a database restored from a backup since the records were last confirmed
// (Restored), and records that they are confirmed now (MarkLineage).
type RestoreChecker interface {
	Restored() (bool, error)
	MarkLineage() error
}

func (st *state) markLineage() error {
	if rc, ok := st.cfg.Store.(RestoreChecker); ok {
		return rc.MarkLineage()
	}
	return nil
}

// holdIfRestored answers a restore (RC-SUITE-1): a backup brings back
// pairings revoked, or ended by Disconnect all, after it was taken, and a
// rollback is otherwise seen only through generations the peers report.
// Every live pairing (awaiting first use, active or dormant) is held
// until an admin confirms it (Resume) or pairs again, written durably,
// audited with a Needs you, and only then is the new lineage recorded.
// Any failure keeps pairing off (New fails) and the next start tries
// again.
func (st *state) holdIfRestored() error {
	rc, ok := st.cfg.Store.(RestoreChecker)
	if !ok {
		return nil
	}
	restored, err := rc.Restored()
	if err != nil {
		return ErrRecords
	}
	if !restored {
		return rc.MarkLineage()
	}
	now := st.cfg.Now()
	var held []*record
	for _, r := range st.sortedRecords() {
		switch r.state {
		case stateAwaiting, stateActive, stateDormant:
			r.state, r.ended = stateHeld, now
			held = append(held, r)
		}
	}
	if len(held) > 0 {
		st.gen++
		if err := st.save(); err != nil {
			return err
		}
	}
	if err := rc.MarkLineage(); err != nil {
		return err
	}
	for _, r := range held {
		st.audit(Event{Kind: KindRestoreHeld, Pair: shortPair(r.pair), Name: r.name, Reason: "restored"})
	}
	st.audit(Event{Kind: KindRestoreHeld, Reason: "restored", NeedsYou: NeedsRestored})
	return nil
}

// decode fills an empty state from the records' plaintext.
func (st *state) decode(plain []byte) error {
	var d disk
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || d.V != 1 {
		return ErrRecords
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrRecords
	}
	if d.Identity.ID == "" {
		if len(d.Records) > 0 {
			return ErrNoIdentity
		}
		return ErrRecords
	}
	id, err := st.openSealed(kit.SlotIdentity, d.Identity.ID, d.Identity.Blob)
	if err != nil {
		return err
	}
	if d.Generation > kit.MaxNumber {
		return ErrRecords
	}
	st.id, st.gen = id, d.Generation
	for _, dr := range d.Records {
		r, err := fromDisk(dr)
		if err != nil {
			return err
		}
		if st.records[r.pair] != nil {
			return ErrRecords
		}
		r.seenSaved = r.lastSeen
		st.records[r.pair] = r
	}
	// Old keys are kept as read, expired ones too: the first look after
	// New drops each through sweepOld, which also moves the records that
	// never followed it to needs re-pairing (6.5), however long the
	// process was down. An expired key never answers (audienceFor).
	for _, o := range d.Old {
		if o.Why != whyRotated && o.Why != whyDisconnected {
			return ErrRecords
		}
		k, err := st.openSealed(kit.SlotOldIdentity, o.ID, o.Blob)
		if err != nil {
			return err
		}
		st.old = append(st.old, &oldKey{id: k, until: time.Unix(o.Until, 0).UTC(), why: o.Why})
	}
	return nil
}

func (st *state) openSealed(slot, idText, blobText string) (kit.Identity, error) {
	idb, err := kit.ParseB64(idText)
	if err != nil || len(idb) != 16 {
		return kit.Identity{}, ErrRecords
	}
	blob, err := kit.ParseB64(blobText)
	if err != nil {
		return kit.Identity{}, ErrIdentity
	}
	id, err := st.cfg.Store.OpenIdentity(slot, kit.KeyID(idb), blob)
	if err != nil {
		return kit.Identity{}, ErrIdentity
	}
	return id, nil
}

// save writes the whole state durably (6.7): it returns only after the
// file is renamed into place, and callers answer only after it returned.
func (st *state) save() error {
	if st.frozen.Load() {
		return ErrRecordsFrozen
	}
	if err := st.write(); err != nil {
		if unsettled(err) {
			st.intent = st.captureIntent()
			st.freezeAll(st.cfg.Now())
			return ErrRecordsFrozen
		}
		return err
	}
	return nil
}

func (st *state) write() error {
	d := disk{V: 1, Generation: st.gen, Old: []diskOld{}, Records: []diskRecord{}}
	blob, err := st.cfg.Store.SealIdentity(kit.SlotIdentity, st.id)
	if err != nil {
		return err
	}
	idv := st.id.ID()
	d.Identity = diskSealed{ID: kit.B64(idv[:]), Blob: kit.B64(blob)}
	for _, o := range st.old {
		b, err := st.cfg.Store.SealIdentity(kit.SlotOldIdentity, o.id)
		if err != nil {
			return err
		}
		oid := o.id.ID()
		d.Old = append(d.Old, diskOld{ID: kit.B64(oid[:]), Blob: kit.B64(b), Until: o.until.Unix(), Why: o.why})
	}
	for _, r := range st.sortedRecords() {
		d.Records = append(d.Records, r.disk())
	}
	plain, err := json.Marshal(d)
	if err != nil {
		return ErrRecords
	}
	st.tried = sha256.Sum256(plain)
	return st.cfg.Store.Save(plain)
}

// printable is the kit's text rule (13.2) for this tool's own box fields.
func printable(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
