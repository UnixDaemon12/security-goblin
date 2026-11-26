package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/UnixDaemon12/security-goblin/internal/ingest"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// run emits finding JSON records, followed by one type=summary record unless
// the output itself failed. Both successful exit and Complete are required.
func run(in io.Reader, out io.Writer, now time.Time) error {
	summary, processErr := ingest.RunOffline(in, out, "fixture", now, ingest.MaxStreamRecords)
	if errors.Is(processErr, ingest.ErrStreamOutput) {
		return processErr
	}
	terminal := struct {
		Type    string         `json:"type"`
		Summary ingest.Summary `json:"summary"`
	}{"summary", summary}
	if err := writeTerminal(out, terminal); err != nil {
		return err
	}
	return processErr
}

var errUsage = errors.New("unsupported offline option")

func runCommand(args []string, in io.Reader, out io.Writer, now time.Time) error {
	if len(args) == 0 {
		return run(in, out, now)
	}
	if len(args) != 1 || args[0] != "--summary-only" {
		return errUsage
	}
	s, count, processErr := ingest.SummarizeOffline(in, "fixture", now, ingest.MaxStreamRecords)
	terminal := struct {
		Type         string         `json:"type"`
		Summary      ingest.Summary `json:"summary"`
		FindingCount int            `json:"finding_count"`
	}{"summary", s, count}
	if err := writeTerminal(out, terminal); err != nil {
		return err
	}
	return processErr
}

func writeTerminal(out io.Writer, terminal any) error {
	b, err := json.Marshal(terminal)
	if err != nil {
		return ingest.ErrStreamOutput
	}
	b = append(b, '\n')
	n, err := out.Write(b)
	if err != nil || n != len(b) {
		return ingest.ErrStreamOutput
	}
	return nil
}
func main() {
	if len(os.Args) > 1 {
		if _, ok := subcommands[os.Args[1]]; ok {
			os.Exit(mainSub(os.Args[1], os.Args[2:]))
		}
	}
	// A fixed synthetic clock makes the sample reproducible, not a live collector.
	if err := runCommand(os.Args[1:], os.Stdin, os.Stdout, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, "usage: aegis [--summary-only]")
			fmt.Fprintln(os.Stderr, "       aegis serve | setup-code | healthcheck | passwd <user> | backup <dest> | restore-check <file> | restore <backup> <empty-datadir> | size-policy | evidence-policy | version | help")
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "offline processing incomplete; input, processing, limit, or output failure")
		os.Exit(1)
	}
}

// mainSub runs a subcommand and returns the process exit status: 0 ok,
// 1 failure, 2 usage error. serve stops on SIGINT or SIGTERM.
func mainSub(name string, args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := runSub(ctx, name, args, cliIO{in: os.Stdin, out: os.Stdout, errOut: os.Stderr, environ: os.Environ(), isTTY: stdinIsTerminal()})
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errSubUsage):
		fmt.Fprint(os.Stderr, usageText)
		return 2
	default:
		fmt.Fprintln(os.Stderr, "aegis "+name+": "+err.Error())
		return 1
	}
}
