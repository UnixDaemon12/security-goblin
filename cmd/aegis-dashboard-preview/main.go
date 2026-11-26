// Command aegis-dashboard-preview prints a standalone synthetic HTML document.
// It starts no server and accepts no arguments, input or file destination.
package main

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxOutput = 24 * 1024
const iconSlot = "BUILTIN_GOBLIN_ICON_BASE64"

//go:embed preview.html
var page string

//go:embed security-goblin.svg
var approvedIcon []byte

var errUsage = errors.New("dashboard preview takes no arguments")
var errOutput = errors.New("synthetic dashboard preview output incomplete")

func run(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errUsage
	}
	// Only compile-time embedded bytes can enter this slot. Base64 contains
	// no HTML quote, angle bracket, whitespace or attribute delimiter.
	if strings.Count(page, iconSlot) != 1 || len(approvedIcon) == 0 ||
		len(page)+base64.StdEncoding.EncodedLen(len(approvedIcon)) > maxOutput {
		return errOutput
	}
	doc := strings.Replace(page, iconSlot, base64.StdEncoding.EncodeToString(approvedIcon), 1)
	n, err := io.WriteString(out, doc)
	if err != nil || n != len(doc) {
		return errOutput
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, "usage: aegis-dashboard-preview")
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, errOutput)
		os.Exit(1)
	}
}
