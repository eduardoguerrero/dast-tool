package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func runAPIScan(ctx context.Context, sm *stateMachine, target, specPath string) ([]byte, error) {
	specURL, err := resolveSpec(specPath)
	if err != nil {
		return nil, err
	}

	if err := sm.client.StartOpenAPIScan(ctx, specURL, target); err != nil {
		return nil, fmt.Errorf("API scan setup failed: %w", err)
	}

	if err := sm.runPassiveScan(ctx); err != nil {
		return nil, err
	}
	if err := sm.runActiveScan(ctx, target); err != nil {
		return nil, err
	}
	return sm.runReport(ctx)
}

func resolveSpec(specPath string) (string, error) {
	if strings.HasPrefix(specPath, "http://") || strings.HasPrefix(specPath, "https://") {
		return specPath, nil
	}
	if _, err := os.Stat(specPath); err != nil {
		return "", fmt.Errorf("OpenAPI spec file not found: %s", specPath)
	}
	abs, err := filepath.Abs(specPath)
	if err != nil {
		return "", fmt.Errorf("cannot resolve OpenAPI spec path: %w", err)
	}
	return "file://" + abs, nil
}
