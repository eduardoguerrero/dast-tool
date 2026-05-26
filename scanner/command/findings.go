package command

import (
	"fmt"
	"slices"

	"dast-tool/dast-analysis/result"
)

func collectURLsFromFindings(target string, findings []result.Finding) []string {
	seen := map[string]bool{target: true}
	urls := []string{target}
	for _, f := range findings {
		if f.Target != "" && !seen[f.Target] {
			seen[f.Target] = true
			urls = append(urls, f.Target)
		}
		for _, u := range f.AffectedURLs {
			if u != "" && !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
	}
	return urls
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
