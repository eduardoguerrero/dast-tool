package engine

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/rs/zerolog"
)

const DefaultReadyTimeout = 5 * time.Minute

type HealthChecker struct {
	port   int
	apiKey string
	logger zerolog.Logger
}

func NewHealthChecker(port int, apiKey string, logger zerolog.Logger) *HealthChecker {
	return &HealthChecker{port: port, apiKey: apiKey, logger: logger}
}

func (h *HealthChecker) WaitReady(ctx context.Context, processDone <-chan struct{}) error {
	url := fmt.Sprintf("http://127.0.0.1:%d/JSON/core/view/version/?apikey=%s", h.port, h.apiKey)
	client := &http.Client{Timeout: 2 * time.Second}

	delay := 500 * time.Millisecond
	const maxDelay = 2 * time.Second

	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("health check request build failed: %w", err)
		}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = resp.Body.Close()
			h.logger.Debug().Int("port", h.port).Msg("Scanner engine is ready")
			return nil
		}
		if resp != nil {
			_ = resp.Body.Close()
		}

		h.logger.Debug().Dur("retry_in", delay).Msg("Waiting for scanner engine to start")

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-processDone:
			return fmt.Errorf("scanner engine exited unexpectedly before becoming ready")
		case <-time.After(delay):
		}

		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}
