package scan

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"dast-tool/dast-analysis/result"
	"dast-tool/dast-analysis/internal/engine"
)

type Runner struct {
	cfg             Config
	mgr             *engine.Manager
	client          *engine.Client
	mu              sync.Mutex
	rawReport       []byte
	scanErr         error
	done            chan struct{}
	scanID          string
	authRuleHeaders []string
}

func NewRunner(cfg Config) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	mgr, err := engine.NewManager(engine.Config{
		ZAPJarPath:    cfg.ZAPJarPath,
		LogDir:        cfg.LogDir,
		ReplacerRules: buildReplacerRules(cfg.Auth),
		Logger:        cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize scanner engine: %w", err)
	}

	scanID := generateScanID()
	return &Runner{
		cfg:    cfg,
		mgr:    mgr,
		done:   make(chan struct{}),
		scanID: scanID,
	}, nil
}

func (r *Runner) Run(ctx context.Context) (<-chan ProgressEvent, error) {
	if err := r.mgr.Start(ctx); err != nil {
		return nil, fmt.Errorf("scanner engine failed to start: %w", err)
	}

	hc := engine.NewHealthChecker(r.mgr.APIPort(), r.mgr.APIKey(), r.cfg.Logger)
	readyCtx, cancel := context.WithTimeout(ctx, engine.DefaultReadyTimeout)
	defer cancel()

	if err := hc.WaitReady(readyCtx, r.mgr.Done()); err != nil {
		_ = r.mgr.Stop(ctx)
		return nil, fmt.Errorf("scanner engine did not become ready: %w", err)
	}

	client, err := engine.NewClient(engine.StartupConfig{
		Port:    r.mgr.APIPort(),
		APIKey:  r.mgr.APIKey(),
		TempDir: "",
	}, r.cfg.Logger)
	if err != nil {
		_ = r.mgr.Stop(ctx)
		return nil, fmt.Errorf("failed to configure scanner session: %w", err)
	}
	r.client = client
	r.authRuleHeaders = client.ListAuthRules(ctx)

	progressCh := make(chan ProgressEvent, 64)
	go r.runScan(ctx, progressCh)

	return progressCh, nil
}

func (r *Runner) runScan(ctx context.Context, ch chan<- ProgressEvent) {
	defer close(ch)
	defer close(r.done)

	poll := r.cfg.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	sm := newStateMachine(r.client, ch, poll, r.cfg.Logger)

	var rawReport []byte
	var err error

	switch r.cfg.Mode {
	case BaselineScan:
		rawReport, err = runBaselineScan(ctx, sm, r.cfg.TargetURL)
	case FullActiveScan:
		rawReport, err = runFullActiveScan(ctx, sm, r.cfg.TargetURL)
	case APIScan:
		rawReport, err = runAPIScan(ctx, sm, r.cfg.TargetURL, r.cfg.OpenAPISpec)
	default:
		err = fmt.Errorf("unknown scan mode: %s", r.cfg.Mode)
	}

	r.mu.Lock()
	r.rawReport = rawReport
	r.scanErr = err
	r.mu.Unlock()

	if err != nil {
		ch <- ProgressEvent{Kind: EventError, Phase: "Scan", Err: err, Message: err.Error()}
	} else {
		ch <- ProgressEvent{Kind: EventDone, Phase: "Scan", Percent: 100, Message: "Scan complete"}
	}
}

func (r *Runner) Findings() ([]result.Finding, error) {
	<-r.done

	r.mu.Lock()
	rawReport := r.rawReport
	scanErr := r.scanErr
	r.mu.Unlock()

	if scanErr != nil {
		return nil, scanErr
	}
	if rawReport == nil {
		return nil, fmt.Errorf("no report generated")
	}

	norm := result.NewNormalizer(r.scanID, r.cfg.Logger)
	return norm.Normalize(rawReport)
}

func (r *Runner) RawReport() ([]byte, error) {
	<-r.done

	r.mu.Lock()
	rawReport := r.rawReport
	scanErr := r.scanErr
	r.mu.Unlock()

	if scanErr != nil {
		return nil, scanErr
	}
	if rawReport == nil {
		return nil, fmt.Errorf("no report generated")
	}
	return rawReport, nil
}

// DiscoveredURLs returns all URLs ZAP visited during the scan for the target.
// Must be called after Run() completes and before Close().
func (r *Runner) DiscoveredURLs(ctx context.Context) ([]string, error) {
	if r.client == nil {
		return nil, fmt.Errorf("scanner not started")
	}
	return r.client.DiscoveredURLs(ctx, r.cfg.TargetURL)
}

func (r *Runner) LoadedAuthRules() []string {
	return r.authRuleHeaders
}

func (r *Runner) EngineLogPath() string {
	if r.mgr != nil {
		return r.mgr.TempLogPath()
	}
	return ""
}

func (r *Runner) Close() error {
	if r.mgr != nil {
		return r.mgr.Stop(context.Background())
	}
	return nil
}

func generateScanID() string {
	key, _ := engine.GenerateAPIKey()
	if len(key) > 16 {
		return key[:16]
	}
	return key
}

func buildReplacerRules(auth AuthConfig) []engine.ReplacerRule {
	var rules []engine.ReplacerRule

	if auth.BearerToken != "" {
		rules = append(rules, engine.ReplacerRule{
			Description: "auth-Authorization",
			MatchString: "Authorization",
			Replacement: "Bearer " + auth.BearerToken,
		})
	}

	for _, h := range auth.Headers {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		rules = append(rules, engine.ReplacerRule{
			Description: "auth-" + strings.TrimSpace(name),
			MatchString: strings.TrimSpace(name),
			Replacement: strings.TrimSpace(value),
		})
	}

	if len(auth.Cookies) > 0 {
		rules = append(rules, engine.ReplacerRule{
			Description: "auth-Cookie",
			MatchString: "Cookie",
			Replacement: strings.Join(auth.Cookies, "; "),
		})
	}

	return rules
}
