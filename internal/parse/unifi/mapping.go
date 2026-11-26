package unifi

import "bytes"

// This file is the single place that knows UniFi field names and event
// classes. Only signature 544 ("Admin Accessed UniFi Network", UniFi Network
// 9.3.33, CEF 0) is confirmed against Ubiquiti's published SIEM example.
// Every other entry is INFERRED from the documented field style and is
// marked certain=false; change it here when a real 9.x/10.x capture shows
// different names. Unknown keys are never read, so they are harmless.

// Class is what a UniFi signature means for Security Goblin.
type Class uint8

const (
	ClassUnknown     Class = iota // no table entry matched: Ignored, counted
	ClassIgnore                   // recognised benign noise (client roam etc.): Ignored
	ClassAuthSuccess              // admin sign-in succeeded -> AuthAttempt/Success
	ClassAuthFailure              // admin sign-in failed -> AuthAttempt/Failure
	ClassConfig                   // admin/config change -> ConfigChange
	ClassFirewall                 // firewall or threat decision -> FirewallPacket
	ClassAuthUnknown              // admin sign-in, outcome not stated -> AuthAttempt/Unknown
)

func (c Class) String() string {
	switch c {
	case ClassIgnore:
		return "ignore"
	case ClassAuthSuccess:
		return "auth_success"
	case ClassAuthFailure:
		return "auth_failure"
	case ClassConfig:
		return "config"
	case ClassFirewall:
		return "firewall"
	case ClassAuthUnknown:
		return "auth_unknown"
	default:
		return "unknown"
	}
}

// rule matches a record. Empty fields match anything; category and
// subCategory compare case-insensitively; nameAny matches when the
// signature name contains any entry, case-insensitively. A rule with
// adminAuth set classifies the name with adminAuthClass and is skipped when
// that finds no sign-in wording.
type rule struct {
	sig         string
	category    string
	subCategory string
	nameAny     []string
	adminAuth   bool
	class       Class
	certain     bool
}

// table is evaluated in order; the first match wins.
var table = []rule{
	{sig: "544", class: ClassAuthSuccess, certain: true},
	{category: "System", subCategory: "Admin", adminAuth: true},
	{subCategory: "Admin", nameAny: []string{"changed", "updated", "created", "deleted", "added", "removed", "modified", "enabled", "disabled", "restored", "reset", "invited", "revoked"}, class: ClassConfig},
	{category: "System", subCategory: "Settings", class: ClassConfig},
	{category: "System", subCategory: "Configuration", class: ClassConfig},
	{category: "Security", subCategory: "Firewall", class: ClassFirewall},
	{category: "Security", subCategory: "Threat", class: ClassFirewall},
	{category: "Security", subCategory: "Intrusion Prevention", class: ClassFirewall},
	{category: "Security", subCategory: "IPS", class: ClassFirewall},
	{category: "Security", subCategory: "Honeypot", class: ClassFirewall},
	{subCategory: "Client", class: ClassIgnore},
	{subCategory: "Clients", class: ClassIgnore},
	{subCategory: "WiFi", class: ClassIgnore},
	{nameAny: []string{"connected", "disconnected", "roamed"}, class: ClassIgnore},
}

// Extension keys read by the mapper. UNCERTAIN unless noted.
const (
	keyCategory    = "UNIFIcategory"    // confirmed (sig 544 example)
	keySubCategory = "UNIFIsubCategory" // confirmed (sig 544 example)
	keyAdmin       = "UNIFIadmin"       // confirmed (sig 544 example)
	keyHost        = "UNIFIhost"        // confirmed (sig 544 example)
	keyAccess      = "UNIFIaccessMethod"
	keySrc         = "src" // CEF standard; confirmed (sig 544 example)
	keyDst         = "dst" // CEF standard
	keySpt         = "spt" // CEF standard
	keyDpt         = "dpt" // CEF standard
	keyProto       = "proto"
	keyMsg         = "msg" // CEF standard
)

// Fallback key lists, tried in order.
var (
	actionKeys  = []string{"act", "UNIFIaction", "UNIFIfirewallAction"}
	ruleKeys    = []string{"UNIFIpolicyName", "UNIFIruleName", "UNIFIruleId"}
	userKeys    = []string{keyAdmin, "UNIFIuser", "suser"}
	clientAddrs = []string{keySrc, "UNIFIclientIp"}
)

// classify picks the first table entry matching the record.
func classify(sig, name, category, subCategory []byte) (Class, bool) {
	for i := range table {
		r := &table[i]
		if r.sig != "" && string(sig) != r.sig {
			continue
		}
		if r.category != "" && !bytes.EqualFold(category, []byte(r.category)) {
			continue
		}
		if r.subCategory != "" && !bytes.EqualFold(subCategory, []byte(r.subCategory)) {
			continue
		}
		if r.nameAny != nil && !containsAnyFold(name, r.nameAny) {
			continue
		}
		if r.adminAuth {
			c, ok := adminAuthClass(name)
			if !ok {
				continue
			}
			return c, false
		}
		return r.class, r.certain
	}
	return ClassUnknown, false
}

// Admin sign-in wording. The outcome mapping fails closed: success needs a
// positive phrase and no negative word; a negative word always means
// failure; sign-in wording with neither is ClassAuthUnknown, never success.
var (
	// failWords mean failure on their own (the historical list); matched at
	// the start of a word, so "unlocked" is not "locked".
	failWords = []string{"fail", "denied", "invalid", "incorrect", "locked", "lockout", "unsuccess", "unauthori"}
	// negWords mean failure when the name also has sign-in wording.
	negWords = []string{"deny", "reject", "error", "block", "bad", "wrong", "refus", "forbid", "expired"}
	// negExact must match a whole word.
	negExact = []string{"not", "cannot", "couldn't", "unable"}
	// authWords mark sign-in wording (substring).
	authWords = []string{"login", "log in", "logon", "log on", "logged", "sign in", "sign-in", "signin", "signed", "authenticat", "accessed", "access attempt"}
	// okPhrases confirm success (substring); so does a word starting with
	// "succe" (successful, succeeded) next to sign-in wording.
	okPhrases = []string{"accessed", "logged in", "logged on", "signed in"}
)

// adminAuthClass classifies a System/Admin signature name. ok=false means
// the name has no sign-in or failure wording, so later table rows (config
// changes) apply.
func adminAuthClass(name []byte) (Class, bool) {
	auth := containsAnyFold(name, authWords)
	switch {
	case wordPrefixAny(name, failWords):
		return ClassAuthFailure, true
	case auth && (wordPrefixAny(name, negWords) || wordExactAny(name, negExact)):
		return ClassAuthFailure, true
	case auth && (containsAnyFold(name, okPhrases) || wordPrefixAny(name, []string{"succe"})):
		return ClassAuthSuccess, true
	case auth:
		return ClassAuthUnknown, true
	}
	return ClassUnknown, false
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// wordPrefixAny reports whether a word of s starts with any entry (ASCII
// case-insensitive). Words are runs of letters and apostrophes.
func wordPrefixAny(s []byte, prefixes []string) bool {
	return eachWord(s, func(w []byte) bool {
		for _, p := range prefixes {
			if len(w) >= len(p) && bytes.EqualFold(w[:len(p)], []byte(p)) {
				return true
			}
		}
		return false
	})
}

// wordExactAny reports whether a word of s equals any entry.
func wordExactAny(s []byte, words []string) bool {
	return eachWord(s, func(w []byte) bool {
		for _, x := range words {
			if bytes.EqualFold(w, []byte(x)) {
				return true
			}
		}
		return false
	})
}

// eachWord calls f for each word of s and reports whether f returned true.
func eachWord(s []byte, f func([]byte) bool) bool {
	for i := 0; i < len(s); {
		if !isLetter(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && (isLetter(s[j]) || s[j] == '\'') {
			j++
		}
		if f(s[i:j]) {
			return true
		}
		i = j
	}
	return false
}

func containsAnyFold(s []byte, subs []string) bool {
	for _, sub := range subs {
		if containsFold(s, sub) {
			return true
		}
	}
	return false
}

// containsFold is an ASCII case-insensitive substring test without
// allocation. s is bounded by MaxRecord.
func containsFold(s []byte, sub string) bool {
	n := len(sub)
	for i := 0; i+n <= len(s); i++ {
		if bytes.EqualFold(s[i:i+n], []byte(sub)) {
			return true
		}
	}
	return false
}

// actionWord maps a firewall action value; ok=false if unknown.
func actionWord(v []byte) (block, ok bool) {
	for _, w := range [...]string{"block", "blocked", "drop", "dropped", "deny", "denied", "reject", "rejected"} {
		if bytes.EqualFold(v, []byte(w)) {
			return true, true
		}
	}
	for _, w := range [...]string{"allow", "allowed", "pass", "passed", "accept", "accepted", "alert", "detected"} {
		if bytes.EqualFold(v, []byte(w)) {
			return false, true
		}
	}
	return false, false
}
