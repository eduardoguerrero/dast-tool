package command

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

// ScanFailedError is returned when findings exceed the --fail-on threshold.
// main.go exits with code 1 on this error; the message is already printed.
type ScanFailedError struct{ Msg string }

func (e *ScanFailedError) Error() string { return e.Msg }

var rootCmd = &cobra.Command{
	Use:           "dast-tool",
	Short:         "DAST Scanner — generates local security reports",
	Long:          "DAST Scanner runs dynamic application security testing against a target URL and saves findings to a local SARIF file.",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true,
	Example: `  dast-tool --url "https://example.com"
  dast-tool --url "https://example.com" --mode full --output report.sarif
  dast-tool --url "https://api.example.com" --mode api --openapi ./spec.yaml`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		return initLogger()
	},
	RunE: runScan,
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	initVersion()
}

func initLogger() error {
	var w io.Writer

	dir := ""
	if exe, err := os.Executable(); err == nil {
		dir = filepath.Join(filepath.Dir(exe), "logs")
	}

	if dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create log directory: %w", err)
		}
		filePath := filepath.Join(dir, "dast-tool.log")
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		w = f
	} else {
		w = zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: "15:04:05"}
	}

	log.Logger = zerolog.New(w).With().Timestamp().Logger().Level(zerolog.InfoLevel)
	return nil
}
