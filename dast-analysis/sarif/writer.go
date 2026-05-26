package sarif

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"dast-tool/dast-analysis/result"
	"github.com/rs/zerolog"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string              `json:"id"`
	Name             string              `json:"name,omitempty"`
	ShortDescription sarifMessage        `json:"shortDescription"`
	FullDescription  sarifMessage        `json:"fullDescription,omitempty"`
	Help             sarifMessage        `json:"help,omitempty"`
	HelpURI          string              `json:"helpUri,omitempty"`
	Properties       sarifRuleProperties `json:"properties,omitempty"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
	References       []string `json:"references,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID           string                `json:"ruleId"`
	Level            string                `json:"level"`
	Message          sarifMessage          `json:"message"`
	Locations        []sarifLocation       `json:"locations,omitempty"`
	RelatedLocations []sarifRelatedLocation `json:"relatedLocations,omitempty"`
	Properties       map[string]any        `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifRelatedLocation struct {
	ID               int                   `json:"id"`
	Message          sarifMessage          `json:"message"`
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifInvocation struct {
	StartTimeUTC        time.Time      `json:"startTimeUtc"`
	EndTimeUTC          time.Time      `json:"endTimeUtc"`
	ExecutionSuccessful bool           `json:"executionSuccessful"`
	Properties          map[string]any `json:"properties,omitempty"`
}

type SarifWriter struct {
	outputPath string
	logger     zerolog.Logger
}

func NewSarifWriter(outputPath string, logger zerolog.Logger) *SarifWriter {
	return &SarifWriter{outputPath: outputPath, logger: logger}
}

func (w *SarifWriter) Write(report result.ScanReport) error {
	sarif := convertToSarif(report)

	data, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal SARIF report: %w", err)
	}

	tmpPath := w.outputPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("failed to write SARIF to %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, w.outputPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to finalize SARIF file at %s: %w", w.outputPath, err)
	}

	w.logger.Info().Str("path", w.outputPath).Int("findings", len(report.Findings)).Msg("SARIF report saved")
	return nil
}

func convertToSarif(report result.ScanReport) sarifReport {
	rules := buildRules(report.Findings)
	results := buildResults(report.Findings)

	invocation := sarifInvocation{
		StartTimeUTC:        report.StartedAt.UTC(),
		EndTimeUTC:          report.CompletedAt.UTC(),
		ExecutionSuccessful: true,
		Properties: map[string]any{
			"target":       report.Target,
			"mode":         report.Mode,
			"detectedTech": report.DetectedTech,
		},
	}

	return sarifReport{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    report.Tool,
						Version: report.ToolVersion,
						Rules:   rules,
					},
				},
				Results:     results,
				Invocations: []sarifInvocation{invocation},
			},
		},
	}
}

func buildRules(fs []result.Finding) []sarifRule {
	order := make([]string, 0, len(fs))
	seen := make(map[string]struct{}, len(fs))
	byID := make(map[string]result.Finding, len(fs))

	for _, f := range fs {
		if _, ok := seen[f.RuleID]; !ok {
			seen[f.RuleID] = struct{}{}
			order = append(order, f.RuleID)
			byID[f.RuleID] = f
		}
	}

	rules := make([]sarifRule, 0, len(order))

	for _, ruleID := range order {
		f := byID[ruleID]
		ruleName := titleToIdentifier(f.Title)
		refs := lookupReferences(ruleName)

		// Fall back to finding-level references (e.g. CVE findings embed their own URLs).
		if len(refs) == 0 {
			for _, r := range f.References {
				if strings.HasPrefix(r, "http") {
					refs = append(refs, r)
				}
			}
		}

		var helpURI string
		if len(refs) > 0 {
			helpURI = refs[0]
		}

		rule := sarifRule{
			ID:               ruleID,
			Name:             ruleName,
			ShortDescription: sarifMessage{Text: f.Title},
			FullDescription:  sarifMessage{Text: f.Description},
			Help:             sarifMessage{Text: f.Solution},
			HelpURI:          helpURI,
			Properties: sarifRuleProperties{
				Tags:             f.Tags,
				Severity:         string(f.Severity),
				SecuritySeverity: severityScore(f.Severity),
				References:       refs,
			},
		}
		rules = append(rules, rule)
	}

	return rules
}

func buildResults(fs []result.Finding) []sarifResult {
	results := make([]sarifResult, 0, len(fs))

	for _, f := range fs {
		urls := f.AffectedURLs
		if len(urls) == 0 {
			urls = []string{f.Target}
		}

		props := map[string]any{
			"confidence": string(f.Confidence),
		}
		if f.Evidence != "" {
			props["evidence"] = f.Evidence
		}
		if f.Parameter != "" {
			props["parameter"] = f.Parameter
		}
		if f.Method != "" {
			props["method"] = f.Method
		}
		if f.OtherInfo != "" {
			props["otherInfo"] = f.OtherInfo
		}

		primary := sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifact{URI: urls[0]},
			},
		}

		var related []sarifRelatedLocation
		for i, u := range urls[1:] {
			related = append(related, sarifRelatedLocation{
				ID:      i + 1,
				Message: sarifMessage{Text: fmt.Sprintf("Also affected: %s", u)},
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifact{URI: u},
				},
			})
		}

		results = append(results, sarifResult{
			RuleID:           f.RuleID,
			Level:            severityToLevel(f.Severity),
			Message:          sarifMessage{Text: fmt.Sprintf("%s at %s", f.Title, urls[0])},
			Locations:        []sarifLocation{primary},
			RelatedLocations: related,
			Properties:       props,
		})
	}

	return results
}

func severityToLevel(s result.Severity) string {
	switch s {
	case result.Critical, result.High:
		return "error"
	case result.Medium:
		return "warning"
	case result.Low:
		return "note"
	default:
		return "none"
	}
}

func severityScore(s result.Severity) string {
	switch s {
	case result.Critical:
		return "9.0"
	case result.High:
		return "7.0"
	case result.Medium:
		return "5.0"
	case result.Low:
		return "2.0"
	default:
		return "0.0"
	}
}

func titleToIdentifier(title string) string {
	var b strings.Builder
	newWord := true
	for _, r := range title {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if newWord {
				b.WriteRune(unicode.ToUpper(r))
				newWord = false
			} else {
				b.WriteRune(r)
			}
		} else {
			newWord = true
		}
	}
	return b.String()
}
