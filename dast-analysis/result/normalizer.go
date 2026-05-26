package result

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/rs/zerolog"
)

type Normalizer struct {
	scanID string
	logger zerolog.Logger
}

func NewNormalizer(scanID string, logger zerolog.Logger) *Normalizer {
	return &Normalizer{scanID: scanID, logger: logger}
}

func (n *Normalizer) Normalize(rawReport []byte) ([]Finding, error) {
	if !json.Valid(rawReport) {
		return nil, fmt.Errorf("invalid JSON in scan report")
	}

	var report zapReport
	if err := json.Unmarshal(rawReport, &report); err != nil {
		return nil, fmt.Errorf("failed to parse scan report: %w", err)
	}

	var raw []Finding
	now := time.Now().UTC()

	for _, site := range report.Site {
		for _, alert := range site.Alerts {
			ruleID := alert.PluginID
			severity := riskCodeToSeverity(alert.RiskCode)
			confidence := translateConfidence(alert.Confidence)
			refs := extractReferences(alert.Reference)
			tags := buildTags(alert.CWEID, alert.WASCID, refs)

			otherInfo := cleanTitle(alert.OtherInfo)
			for _, inst := range alert.Instances {
				evidence := truncateEvidence(inst.Evidence)
				id := deriveID(ruleID, inst.URI, inst.Method+inst.Param+evidence)

				raw = append(raw, Finding{
					ID:           id,
					RuleID:       ruleID,
					Title:        cleanTitle(alert.Name),
					Severity:     severity,
					Confidence:   confidence,
					Target:       inst.URI,
					Method:       inst.Method,
					Parameter:    inst.Param,
					Attack:       inst.Attack,
					Evidence:     evidence,
					Description:  cleanTitle(alert.Desc),
					OtherInfo:    otherInfo,
					Solution:     cleanTitle(alert.Solution),
					References:   refs,
					Tags:         tags,
					DiscoveredAt: now,
					ScanID:       n.scanID,
				})
			}

			if len(alert.Instances) == 0 {
				id := deriveID(ruleID, site.Name, "")
				raw = append(raw, Finding{
					ID:           id,
					RuleID:       ruleID,
					Title:        cleanTitle(alert.Name),
					Severity:     severity,
					Confidence:   confidence,
					Target:       site.Name,
					Description:  cleanTitle(alert.Desc),
					OtherInfo:    otherInfo,
					Solution:     cleanTitle(alert.Solution),
					References:   refs,
					Tags:         tags,
					DiscoveredAt: now,
					ScanID:       n.scanID,
				})
			}
		}
	}

	deduped := deduplicate(raw)
	sortBySeverity(deduped)

	n.logger.Debug().Int("raw", len(raw)).Int("deduplicated", len(deduped)).Msg("Findings normalized")
	return deduped, nil
}

func deduplicate(fs []Finding) []Finding {
	seen := make(map[string]bool, len(fs))
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if !seen[f.ID] {
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	return out
}

var severityOrder = map[Severity]int{
	Critical:      0,
	High:          1,
	Medium:        2,
	Low:           3,
	Informational: 4,
}

func sortBySeverity(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		oi := severityOrder[fs[i].Severity]
		oj := severityOrder[fs[j].Severity]
		if oi != oj {
			return oi < oj
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}
