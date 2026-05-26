package command

import (
	"testing"

	"dast-tool/dast-analysis/result"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func findings(ruleIDs ...string) []result.Finding {
	fs := make([]result.Finding, len(ruleIDs))
	for i, id := range ruleIDs {
		fs[i] = result.Finding{RuleID: id, Target: "http://example.com"}
	}
	return fs
}

func cfg(ruleIDs ...string) *ignoreConfig {
	entries := make([]ignoreEntry, len(ruleIDs))
	for i, id := range ruleIDs {
		entries[i] = ignoreEntry{RuleID: id}
	}
	return &ignoreConfig{Ignore: entries}
}

func TestApplyIgnore_NilCfgReturnsOriginal(t *testing.T) {
	fs := findings("R1", "R2")
	out, suppressed := applyIgnore(fs, nil)
	assert.Equal(t, fs, out)
	assert.Equal(t, 0, suppressed)
}

func TestApplyIgnore_EmptyIgnoreListReturnsOriginal(t *testing.T) {
	fs := findings("R1", "R2")
	out, suppressed := applyIgnore(fs, &ignoreConfig{})
	assert.Equal(t, fs, out)
	assert.Equal(t, 0, suppressed)
}

func TestApplyIgnore_SuppressesMatchingRule(t *testing.T) {
	fs := findings("10096", "10020", "10038")
	out, suppressed := applyIgnore(fs, cfg("10096"))
	require.Len(t, out, 2)
	assert.Equal(t, 1, suppressed)
	for _, f := range out {
		assert.NotEqual(t, "10096", f.RuleID)
	}
}

func TestApplyIgnore_SuppressesAllMatches(t *testing.T) {
	fs := findings("R1", "R2", "R3")
	out, suppressed := applyIgnore(fs, cfg("R1", "R2", "R3"))
	assert.Empty(t, out)
	assert.Equal(t, 3, suppressed)
}

func TestApplyIgnore_CaseInsensitiveMatch(t *testing.T) {
	fs := findings("CVE-2021-41773")
	out, suppressed := applyIgnore(fs, cfg("cve-2021-41773"))
	assert.Empty(t, out)
	assert.Equal(t, 1, suppressed)
}

func TestApplyIgnore_NoMatchReturnsAllFindings(t *testing.T) {
	fs := findings("R1", "R2")
	out, suppressed := applyIgnore(fs, cfg("R99"))
	assert.Len(t, out, 2)
	assert.Equal(t, 0, suppressed)
}

func TestApplyIgnore_EmptyFindingsAlwaysZero(t *testing.T) {
	out, suppressed := applyIgnore(nil, cfg("R1"))
	assert.Empty(t, out)
	assert.Equal(t, 0, suppressed)
}

func TestApplyIgnore_PreservesNonSuppressedOrder(t *testing.T) {
	fs := findings("A", "B", "C", "D")
	out, suppressed := applyIgnore(fs, cfg("B"))
	require.Len(t, out, 3)
	assert.Equal(t, 1, suppressed)
	assert.Equal(t, "A", out[0].RuleID)
	assert.Equal(t, "C", out[1].RuleID)
	assert.Equal(t, "D", out[2].RuleID)
}
