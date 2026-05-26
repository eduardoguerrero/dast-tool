package main

import (
	"os"

	"github.com/rs/zerolog"
	"dast-tool/command"
)

func main() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMs

	if err := command.Execute(); err != nil {
		os.Exit(1)
	}
}
