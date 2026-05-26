package command

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dast-tool/assets"
	"dast-tool/dast-analysis/cve"
	"dast-tool/dast-analysis/idor"
	"dast-tool/dast-analysis/result"
	"dast-tool/dast-analysis/sarif"
	"dast-tool/dast-analysis/scan"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var (
	targetURL   string
	scanMode    string
	openAPISpec string
	outputFile  string
	scanTimeout time.Duration
	failOn      string
	collapse    bool
	minSeverity string
	verbose     bool
	details     bool
	ignoreFile  string
	authBearer  string
	authHeaders []string
	authCookies []string
	checkIDOR   bool
)

func init() {
	rootCmd.Flags().StringVarP(&targetURL, "url", "u", "", "Target URL to scan (required)")
	rootCmd.Flags().StringVar(&scanMode, "mode", "baseline", "Scan mode: baseline, full, or api")
	rootCmd.Flags().StringVar(&openAPISpec, "openapi", "", "Path or URL to OpenAPI spec (required for --mode api)")
	rootCmd.Flags().StringVar(&outputFile, "output", "", "Output file path for the findings report (default: report-<timestamp>.sarif)")
	rootCmd.Flags().DurationVar(&scanTimeout, "timeout", 30*time.Minute, "Maximum scan duration")
	rootCmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with code 1 if findings exist at or above this severity: critical, high, medium, low")
	rootCmd.Flags().BoolVar(&collapse, "collapse", false, "Group findings by rule, merging all affected URLs into a single entry")
	rootCmd.Flags().StringVar(&minSeverity, "min-severity", "informational", "Minimum severity to include in report and output: informational, low, medium, high, critical")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show engine startup details")
	rootCmd.Flags().BoolVar(&details, "detail-url", false, "Show affected URLs for each finding")
	rootCmd.Flags().StringVar(&ignoreFile, "ignore-file", ".dast-ignore", "Path to ignore file (YAML or JSON) for suppressing known false positives")
	rootCmd.Flags().StringVar(&authBearer, "auth-bearer", "", "Bearer token — injects Authorization: Bearer <token> into every request")
	rootCmd.Flags().StringArrayVar(&authHeaders, "auth-header", nil, "Custom header to inject as \"Name: Value\" (repeatable)")
	rootCmd.Flags().StringArrayVar(&authCookies, "auth-cookie", nil, "Cookie to inject as \"NAME=VALUE\" (repeatable)")
	rootCmd.Flags().BoolVar(&checkIDOR, "check-idor", false, "Probe numeric GET parameters for IDOR (requires --auth-bearer or --auth-cookie)")

	_ = rootCmd.MarkFlagRequired("url")
}

func runScan(cmd *cobra.Command, args []string) error {
	logStep("Starting DAST Scanner")
	logger := log.Logger

	ignoreCfg, err := loadIgnoreFile(ignoreFile)
	if err != nil {
		return err
	}
	switch {
	case ignoreCfg == nil:
		logStep(fmt.Sprintf("Ignore file not found (%s) — all findings will be reported", ignoreFile))
	case len(ignoreCfg.Ignore) == 0:
		logStep(fmt.Sprintf("Ignore file found (%s) but no rules defined", ignoreFile))
	default:
		ids := make([]string, len(ignoreCfg.Ignore))
		for i, e := range ignoreCfg.Ignore {
			ids[i] = e.RuleID
		}
		logStep(fmt.Sprintf("Ignore rules active (%d): %s", len(ignoreCfg.Ignore), strings.Join(ids, ", ")))
	}

	if scanMode == "api" && openAPISpec == "" {
		return fmt.Errorf("--openapi is required when --mode api")
	}

	resolvedJarPath, engineCleanup, err := resolveEnginePaths()
	if err != nil {
		return err
	}
	if engineCleanup != nil {
		defer engineCleanup()
	}

	mode, err := parseScanMode(scanMode)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()

	logDir := ""
	if exe, err := os.Executable(); err == nil {
		logDir = filepath.Join(filepath.Dir(exe), "logs")
	}

	cfg := scan.Config{
		TargetURL:   targetURL,
		OpenAPISpec: openAPISpec,
		Mode:        mode,
		Timeout:     scanTimeout,
		ZAPJarPath:  resolvedJarPath,
		LogDir:      logDir,
		Auth: scan.AuthConfig{
			BearerToken: authBearer,
			Headers:     authHeaders,
			Cookies:     authCookies,
		},
		Logger: logger,
	}

	if authBearer != "" {
		logStep("Auth: bearer token configured")
	}
	if len(authHeaders) > 0 {
		logStep(fmt.Sprintf("Auth: %d custom header(s) configured", len(authHeaders)))
	}
	if len(authCookies) > 0 {
		logStep(fmt.Sprintf("Auth: %d cookie(s) configured", len(authCookies)))
	}

	runner, err := scan.NewRunner(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize scanner: %w", err)
	}
	defer runner.Close()

	logStep(fmt.Sprintf("Scanning: %s [mode: %s]", targetURL, scanMode))
	logger.Info().Str("target", targetURL).Str("mode", scanMode).Msg("Starting DAST scan")

	detectedTech := detectTech(ctx, targetURL)
	if len(detectedTech) > 0 {
		logStep(fmt.Sprintf("Detected technologies: %s", strings.Join(detectedTech, ", ")))
	}

	if verbose {
		logStep("Starting engine...")
	}
	startedAt := time.Now()

	engineReady := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		elapsed := 0
		for {
			select {
			case <-engineReady:
				return
			case <-ticker.C:
				elapsed += 10
				if verbose {
					logStep(fmt.Sprintf("Waiting for engine to start... (%ds)", elapsed))
				}
			}
		}
	}()

	progressCh, err := runner.Run(ctx)
	close(engineReady)
	if err != nil {
		return fmt.Errorf("failed to start scan: %w", err)
	}
	if verbose {
		logStep(fmt.Sprintf("Engine ready (log: %s)", runner.EngineLogPath()))
		authConfigured := authBearer != "" || len(authHeaders) > 0 || len(authCookies) > 0
		if rules := runner.LoadedAuthRules(); len(rules) > 0 {
			logStep(fmt.Sprintf("Auth rules active (%d): %s", len(rules), strings.Join(rules, ", ")))
		} else if authConfigured {
			logStep("Auth: rules configured but could not be confirmed by engine (see dist/logs/dast-tool.log)")
		}
	}

	renderProgress(progressCh)

	// Collect all URLs ZAP visited during the spider phase.
	var spiderURLs []string
	if checkIDOR && (authBearer != "" || len(authCookies) > 0) {
		if urls, err := runner.DiscoveredURLs(ctx); err == nil {
			spiderURLs = urls
		}
		candidates := idor.Candidates(spiderURLs)
		if len(candidates) > 0 {
			logStep(fmt.Sprintf("Spider discovered %d URLs — %d IDOR candidate parameter(s):", len(spiderURLs), len(candidates)))
			for _, c := range candidates {
				logStep(fmt.Sprintf("  → %s", c))
			}
		} else {
			logStep(fmt.Sprintf("Spider discovered %d URLs — no IDOR candidate parameters found", len(spiderURLs)))
		}
	}

	scanFindings, err := runner.Findings()
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	allTech := mergeTechFromFindings(detectedTech, scanFindings)
	if cveFindings := cve.Check(targetURL, allTech); len(cveFindings) > 0 {
		logStep(fmt.Sprintf("Server CVEs identified: %d (based on detected version)", len(cveFindings)))
		scanFindings = append(cveFindings, scanFindings...)
	}

	if checkIDOR {
		if authBearer == "" && len(authCookies) == 0 {
			logStep("IDOR check skipped — requires --auth-bearer or --auth-cookie")
		} else {
			idorURLs := spiderURLs
			if len(idorURLs) == 0 {
				idorURLs = collectURLsFromFindings(targetURL, scanFindings)
			}
			logStep(fmt.Sprintf("Running IDOR probe on %d URL(s)...", len(idorURLs)))
			if idorFindings := idor.Check(targetURL, idorURLs, cfg.Auth); len(idorFindings) > 0 {
				logStep(fmt.Sprintf("IDOR candidates identified: %d", len(idorFindings)))
				scanFindings = append(scanFindings, idorFindings...)
			} else {
				logStep("IDOR check complete — no vulnerabilities found")
			}
		}
	}

	if collapse {
		scanFindings = collapseByRule(scanFindings)
	}

	if ignoreCfg != nil && len(ignoreCfg.Ignore) > 0 {
		var suppressed int
		scanFindings, suppressed = applyIgnore(scanFindings, ignoreCfg)
		if suppressed > 0 {
			logStep(fmt.Sprintf("Suppressed %d finding(s) via ignore rules — not included in report or fail-on check", suppressed))
		} else {
			logStep("Ignore rules active but no findings matched — nothing suppressed")
		}
	}

	scanFindings, err = filterBySeverity(scanFindings, minSeverity)
	if err != nil {
		return err
	}

	summary := buildSummary(scanFindings)
	report := result.ScanReport{
		Tool:         "DAST Tool",
		Target:       targetURL,
		StartedAt:    startedAt,
		CompletedAt:  time.Now(),
		Mode:         scanMode,
		ToolVersion:  Version,
		DetectedTech: detectedTech,
		Summary:      summary,
		Findings:     scanFindings,
	}

	path := outputFile
	if path == "" {
		ts := startedAt.Format("20060102-150405")
		reportsDir := filepath.Dir(os.Args[0])
		if exe, exeErr := os.Executable(); exeErr == nil {
			reportsDir = filepath.Dir(exe)
		}
		if err := os.MkdirAll(reportsDir, 0o755); err != nil {
			return fmt.Errorf("failed to create reports directory: %w", err)
		}
		path = filepath.Join(reportsDir, fmt.Sprintf("report-%s.sarif", ts))
	}

	w := sarif.NewSarifWriter(path, logger)
	if err := w.Write(report); err != nil {
		return fmt.Errorf("failed to write SARIF report: %w", err)
	}

	logStep(fmt.Sprintf("Report saved → %s", path))

	s := report.Summary
	duration := time.Since(startedAt).Round(time.Second)
	writeGitHubSummary(report, duration)
	logStep(fmt.Sprintf("Summary — Critical: %d | High: %d | Medium: %d | Low: %d | Info: %d | Total: %d",
		s.Critical, s.High, s.Medium, s.Low, s.Informational, len(scanFindings)))
	logStep(fmt.Sprintf("Duration: %s", duration))

	printFindings(scanFindings)

	logStep("Scan complete.")
	logger.Info().Int("findings", len(scanFindings)).Msg("Scan complete — findings saved locally")

	if failOn != "" {
		if err := checkFailOn(failOn, s); err != nil {
			logStep(fmt.Sprintf("FAILED: %s", err))
			return &ScanFailedError{Msg: err.Error()}
		}
	}

	return nil
}

func parseScanMode(m string) (scan.ScanMode, error) {
	switch m {
	case "baseline":
		return scan.BaselineScan, nil
	case "full":
		return scan.FullActiveScan, nil
	case "api":
		return scan.APIScan, nil
	default:
		return "", fmt.Errorf("unknown scan mode %q: must be baseline, full, or api", m)
	}
}

func resolveEnginePaths() (resolvedJar string, cleanup func(), err error) {
	resolvedJar, cleanup, err = assets.ExtractEngine()
	if err != nil {
		return "", nil, fmt.Errorf("failed to extract embedded engine: %w", err)
	}
	return resolvedJar, cleanup, nil
}
