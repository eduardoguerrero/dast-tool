package scan

import "context"

func runFullActiveScan(ctx context.Context, sm *stateMachine, target string) ([]byte, error) {
	if err := sm.runSpider(ctx, target); err != nil {
		return nil, err
	}
	if err := sm.runPassiveScan(ctx); err != nil {
		return nil, err
	}
	if err := sm.runActiveScan(ctx, target); err != nil {
		return nil, err
	}
	return sm.runReport(ctx)
}
