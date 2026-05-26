package command

import (
	"fmt"
	"time"

	"dast-tool/dast-analysis/result"
	"dast-tool/dast-analysis/scan"
	"github.com/rs/zerolog/log"
)

func logStep(msg string) {
	fmt.Printf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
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
