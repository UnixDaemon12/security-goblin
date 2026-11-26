// Command aegis-capsule-preview displays a built-in synthetic incident.
// It does not ingest input, open an export destination, or contact services.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/UnixDaemon12/security-goblin/internal/capsule"
)

var errUsage = errors.New("preview takes no arguments")
var errOutput = errors.New("synthetic capsule preview output incomplete")

func run(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errUsage
	}
	incident := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	data, err := capsule.Render(capsule.Input{
		Observed:          incident,
		Received:          incident.Add(time.Second),
		Exported:          incident.Add(10 * time.Minute),
		MaxAge:            5 * time.Minute,
		DetectionComplete: false,
		Assets:            []uint64{701, 903},
		Atlas:             &capsule.Atlas{Revision: 1, Observed: incident},
	})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := out.Write(data)
	if err != nil || n != len(data) {
		return errOutput
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, "usage: aegis-capsule-preview")
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, errOutput)
		os.Exit(1)
	}
}
