package printscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
)

// PrintVerbs are fmt's verbs and flags a credential holder is printed
// with: the ones fmt hands to Format, and %w, which for a value that is not
// an error makes fmt print the fields instead.
var PrintVerbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%t", "%x", "%X", "%o", "%O", "%b", "%e", "%U", "%c", "%10.3v", "%-8d", "% x", "%#o", "%w"}

// PrintedEveryWay prints v with every verb of PrintVerbs, also through a
// format that is not a constant, as fmt.Errorf(format, v) would (vet checks
// only a constant format; for %w on a value that is not an error fmt then
// prints the fields, the same in Sprintf and Errorf), inside an exported
// and an unexported struct field, in a slice and a map, and through
// log/slog's text and JSON handlers, alone and in a struct.
func PrintedEveryWay(v any) []string {
	var out []string
	for _, verb := range PrintVerbs {
		format := "check: " + verb
		out = append(out, fmt.Sprintf(verb, v), fmt.Sprintf(format, v))
		out = append(out, fmt.Sprintf(verb, struct{ V any }{v}), fmt.Sprintf(verb, struct{ v any }{v}))
		out = append(out, fmt.Sprintf(verb, []any{v}), fmt.Sprintf(verb, map[string]any{"v": v}))
	}
	for _, h := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var b bytes.Buffer
		slog.New(h(&b)).Info("held", "v", v, "w", struct{ V any }{v})
		out = append(out, b.String())
	}
	return out
}

// PrintsOnly lists each way v does not print as exactly want: alone, for
// every verb of PrintVerbs but %w (for which fmt prints the fields; see
// PrintedEveryWay), in an exported struct field with %v, and in log/slog's
// text and JSON handlers.
func PrintsOnly(v any, want string) []string {
	var bad []string
	check := func(how, got, exp string) {
		if got != exp {
			bad = append(bad, fmt.Sprintf("%s: %.300q, want %q", how, got, exp))
		}
	}
	for _, verb := range PrintVerbs {
		if verb != "%w" {
			check(verb, fmt.Sprintf(verb, v), want)
		}
	}
	check("%v in a field", fmt.Sprintf("%v", struct{ V any }{v}), "{"+want+"}")
	quoted, _ := json.Marshal(want)
	for name, h := range map[string]struct {
		handler func(*bytes.Buffer) slog.Handler
		suffix  string
	}{
		"slog text": {func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) }, " v=" + want + "\n"},
		"slog JSON": {func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) }, `"v":` + string(quoted) + "}\n"},
	} {
		var b bytes.Buffer
		slog.New(h.handler(&b)).Info("held", "v", v)
		if !strings.HasSuffix(b.String(), h.suffix) {
			bad = append(bad, fmt.Sprintf("%s: %.300q, want it to end %q", name, b.String(), h.suffix))
		}
	}
	return bad
}

// Shows lists, for each printed text that holds one of secrets as itself
// or as fmt prints its bytes (%x, %X, % x, % X, %d of a []byte), the text
// and what it shows.
func Shows(printed []string, secrets ...string) []string {
	var forms []string
	for _, s := range secrets {
		if s == "" {
			continue
		}
		forms = append(forms, s, fmt.Sprintf("%x", s), fmt.Sprintf("%X", s), fmt.Sprintf("% x", s), fmt.Sprintf("% X", s), strings.Trim(fmt.Sprint([]byte(s)), "[]"))
	}
	var bad []string
	for _, out := range printed {
		for _, f := range forms {
			if strings.Contains(out, f) {
				bad = append(bad, fmt.Sprintf("shows %.24q: %.300s", f, out))
				break
			}
		}
	}
	return bad
}
