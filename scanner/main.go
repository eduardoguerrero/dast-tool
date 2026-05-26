package main

import (
	"errors"
	"fmt"
	"os"

	"dast-tool/command"
	"github.com/rs/zerolog"
)

func main() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMs

	err := command.Execute()
	if err == nil {
		return
	}

	// --fail-on threshold exceeded: message already printed, just exit 1.
	var failErr *command.ScanFailedError
	if errors.As(err, &failErr) {
		os.Exit(1)
	}

	// Any other error: print and exit 1.
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}
