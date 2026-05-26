package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"dast-tool/dast-analysis/internal/engine"
)


type stateMachine struct {
	client     *engine.Client
	pollInterval time.Duration
	progressCh chan<- ProgressEvent
	logger     zerolog.Logger
}

func newStateMachine(client *engine.Client, ch chan<- ProgressEvent, pollInterval time.Duration, logger zerolog.Logger) *stateMachine {
	return &stateMachine{client: client, pollInterval: pollInterval, progressCh: ch, logger: logger}
}

func (sm *stateMachine) emit(e ProgressEvent) {
	select {
	case sm.progressCh <- e:
	default:
		sm.logger.Debug().Str("kind", string(e.Kind)).Str("phase", e.Phase).Msg("progress event dropped: channel full")
	}
}

func (sm *stateMachine) runSpider(ctx context.Context, target string) error {
	sm.emit(ProgressEvent{Kind: EventStarted, Phase: "Discovery", Percent: 0, Message: "Starting discovery"})

	scanID, err := sm.client.StartSpider(ctx, target)
	if err != nil {
		return fmt.Errorf("discovery failed to start: %w", err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sm.pollInterval):
		}

		pct, err := sm.client.SpiderStatus(ctx, scanID)
		if err != nil {
			return fmt.Errorf("discovery status check failed: %w", err)
		}

		sm.emit(ProgressEvent{
			Kind:    EventSpiderProgress,
			Phase:   "Discovery",
			Percent: pct,
			Message: fmt.Sprintf("Discovery %d%% complete", pct),
		})

		if pct >= 100 {
			return nil
		}
	}
}

func (sm *stateMachine) runPassiveScan(ctx context.Context) error {
	sm.emit(ProgressEvent{Kind: EventStarted, Phase: "Passive Analysis", Percent: 0, Message: "Starting passive analysis"})

	if err := sm.client.StartPassiveScan(ctx); err != nil {
		return fmt.Errorf("passive analysis failed to start: %w", err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sm.pollInterval):
		}

		remaining, err := sm.client.PassiveScanQueueSize(ctx)
		if err != nil {
			return fmt.Errorf("passive analysis status check failed: %w", err)
		}

		sm.emit(ProgressEvent{
			Kind:    EventPassiveProgress,
			Phase:   "Passive Analysis",
			Percent: -1,
			Message: fmt.Sprintf("Passive analysis — %d messages remaining", remaining),
		})

		if remaining == 0 {
			return nil
		}
	}
}

func (sm *stateMachine) runActiveScan(ctx context.Context, target string) error {
	sm.emit(ProgressEvent{Kind: EventStarted, Phase: "Active Analysis", Percent: 0, Message: "Starting active analysis"})

	scanID, err := sm.client.StartActiveScan(ctx, target)
	if err != nil {
		return fmt.Errorf("active analysis failed to start: %w", err)
	}

	for {
		select {
		case <-ctx.Done():
			_ = sm.client.StopActiveScan(ctx, scanID)
			return ctx.Err()
		case <-time.After(sm.pollInterval):
		}

		pct, err := sm.client.ActiveScanStatus(ctx, scanID)
		if err != nil {
			return fmt.Errorf("active analysis status check failed: %w", err)
		}

		sm.emit(ProgressEvent{
			Kind:    EventActiveProgress,
			Phase:   "Active Analysis",
			Percent: pct,
			Message: fmt.Sprintf("Active analysis %d%% complete", pct),
		})

		if pct >= 100 {
			return nil
		}
	}
}

func (sm *stateMachine) runReport(ctx context.Context) ([]byte, error) {
	sm.emit(ProgressEvent{Kind: EventReportReady, Phase: "Report", Percent: -1, Message: "Generating report"})
	return sm.client.GenerateJSONReport(ctx)
}
