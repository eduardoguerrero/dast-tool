package command

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"dast-tool/dast-analysis/result"
	"gopkg.in/yaml.v3"
)

type ignoreEntry struct {
	RuleID string `yaml:"ruleId" json:"ruleId"`
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

type ignoreConfig struct {
	Ignore []ignoreEntry `yaml:"ignore" json:"ignore"`
}

// loadIgnoreFile reads a .dast-ignore file (YAML or JSON).
// Returns nil without error when the file does not exist.
func loadIgnoreFile(path string) (*ignoreConfig, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read ignore file %s: %w", path, err)
	}

	var cfg ignoreConfig
	if strings.HasSuffix(path, ".json") {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
		}
	} else {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("invalid YAML in %s: %w", path, err)
		}
	}
	return &cfg, nil
}

// applyIgnore removes findings whose RuleID appears in the ignore list.
// Returns the original slice unchanged when cfg is nil or empty.
func applyIgnore(findings []result.Finding, cfg *ignoreConfig) ([]result.Finding, int) {
	if cfg == nil || len(cfg.Ignore) == 0 {
		return findings, 0
	}

	skip := make(map[string]bool, len(cfg.Ignore))
	for _, e := range cfg.Ignore {
		skip[strings.ToLower(e.RuleID)] = true
	}

	out := make([]result.Finding, 0, len(findings))
	suppressed := 0
	for _, f := range findings {
		if skip[strings.ToLower(f.RuleID)] {
			suppressed++
			continue
		}
		out = append(out, f)
	}
	return out, suppressed
}
