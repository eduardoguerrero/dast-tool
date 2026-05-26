package command

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"dast-tool/assets"
	"dast-tool/dast-analysis/cve"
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

	_ = rootCmd.MarkFlagRequired("url")
}

func logStep(msg string) {
	fmt.Printf("[%s] %s\n", time.Now().Format("2005-01-03 16:01:01"), msg)
}

func printFindings(fs []result.Finding) {
	if len(fs) == 0 {
		return
	}

	severityOrder := []result.Severity{
		result.Critical,
		result.High,
		result.Medium,
		result.Low,
		result.Informational,
	}

	grouped := make(map[result.Severity][]result.Finding, 5)
	for _, f := range fs {
		grouped[f.Severity] = append(grouped[f.Severity], f)
	}

	fmt.Println()
	fmt.Println("  Findings:")
	for _, sev := range severityOrder {
		group, ok := grouped[sev]
		if !ok {
			continue
		}
		for _, f := range group {
			urls := f.AffectedURLs
			if len(urls) == 0 {
				urls = []string{f.Target}
			}
			label := fmt.Sprintf("[%s]", sev)
			fmt.Printf("  %-12s %-55s %d URL(s)\n", label, f.Title, len(urls))
			if details {
				for _, u := range urls {
					fmt.Printf("               %s\n", u)
				}
			}
		}
	}
	fmt.Println()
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

	scanFindings, err := runner.Findings()
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	allTech := mergeTechFromFindings(detectedTech, scanFindings)
	if cveFindings := cve.Check(targetURL, allTech); len(cveFindings) > 0 {
		logStep(fmt.Sprintf("Server CVEs identified: %d (based on detected version)", len(cveFindings)))
		scanFindings = append(cveFindings, scanFindings...)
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
			os.Exit(1)
		}
	}

	return nil
}

func collapseByRule(fs []result.Finding) []result.Finding {
	order := make([]string, 0, len(fs))
	byRule := make(map[string]*result.Finding, len(fs))

	for i := range fs {
		f := &fs[i]
		if _, seen := byRule[f.RuleID]; !seen {
			order = append(order, f.RuleID)
			copy := *f
			copy.AffectedURLs = []string{f.Target}
			byRule[f.RuleID] = &copy
		} else {
			rep := byRule[f.RuleID]
			if !slices.Contains(rep.AffectedURLs, f.Target) {
				rep.AffectedURLs = append(rep.AffectedURLs, f.Target)
			}
		}
	}

	out := make([]result.Finding, 0, len(order))
	for _, ruleID := range order {
		out = append(out, *byRule[ruleID])
	}
	return out
}

func checkFailOn(severity string, s result.Summary) error {
	type level struct {
		name  string
		count int
	}
	levels := []level{
		{"low", s.Low},
		{"medium", s.Medium},
		{"high", s.High},
		{"critical", s.Critical},
	}

	threshold := -1
	for i, l := range levels {
		if l.name == severity {
			threshold = i
			break
		}
	}
	if threshold == -1 {
		return fmt.Errorf("unknown severity %q: must be critical, high, medium, or low", severity)
	}

	for _, l := range levels[threshold:] {
		if l.count > 0 {
			return fmt.Errorf("%d %s finding(s) found (--fail-on %s)", l.count, l.name, severity)
		}
	}
	return nil
}

func renderProgress(ch <-chan scan.ProgressEvent) {
	lastPhase := ""
	lastPct := -1
	for event := range ch {
		log.Info().Str("phase", event.Phase).Str("kind", string(event.Kind)).Msg(event.Message)
		switch event.Kind {
		case scan.EventStarted:
			lastPhase = event.Phase
			lastPct = -1
			logStep(fmt.Sprintf("[%s] Starting...", event.Phase))
		case scan.EventSpiderProgress, scan.EventActiveProgress:
			if event.Percent >= 0 && event.Percent != lastPct {
				lastPct = event.Percent
				logStep(fmt.Sprintf("[%s] %d%%", event.Phase, event.Percent))
			}
		case scan.EventPassiveProgress:
			if event.Phase != lastPhase {
				lastPhase = event.Phase
				logStep(fmt.Sprintf("[%s] Analysing...", event.Phase))
			}
		case scan.EventReportReady:
			logStep(fmt.Sprintf("[%s] Generating report...", event.Phase))
		case scan.EventError:
			logStep(fmt.Sprintf("[%s] Error: %v", event.Phase, event.Err))
		}
	}
}

func buildSummary(fs []result.Finding) result.Summary {
	s := result.Summary{}
	for _, f := range fs {
		switch f.Severity {
		case result.Critical:
			s.Critical++
		case result.High:
			s.High++
		case result.Medium:
			s.Medium++
		case result.Low:
			s.Low++
		case result.Informational:
			s.Informational++
		}
	}
	return s
}

func filterBySeverity(fs []result.Finding, min string) ([]result.Finding, error) {
	order := map[result.Severity]int{
		result.Informational: 0,
		result.Low:           1,
		result.Medium:        2,
		result.High:          3,
		result.Critical:      4,
	}
	threshold, ok := order[result.Severity(min)]
	if !ok {
		return nil, fmt.Errorf("unknown severity %q: must be informational, low, medium, high, or critical", min)
	}
	out := make([]result.Finding, 0, len(fs))
	for _, f := range fs {
		if order[f.Severity] >= threshold {
			out = append(out, f)
		}
	}
	return out, nil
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
