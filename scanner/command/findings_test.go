package command

import (
	"testing"

	"dast-tool/dast-analysis/result"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeF(ruleID, target string, sev result.Severity) result.Finding {
	return result.Finding{RuleID: ruleID, Target: target, Severity: sev}
}

// ── collapseByRule ────────────────────────────────────────────────────────────

func TestCollapseByRule_EmptyInput(t *testing.T) {
	assert.Empty(t, collapseByRule(nil))
}

func TestCollapseByRule_SingleFinding(t *testing.T) {
	fs := []result.Finding{makeF("R1", "http://a.com", result.High)}
	out := collapseByRule(fs)
	require.Len(t, out, 1)
	assert.Equal(t, []string{"http://a.com"}, out[0].AffectedURLs)
}

func TestCollapseByRule_MergesSameRule(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "http://a.com/1", result.High),
		makeF("R1", "http://a.com/2", result.High),
		makeF("R1", "http://a.com/3", result.High),
	}
	out := collapseByRule(fs)
	require.Len(t, out, 1)
	assert.ElementsMatch(t, []string{"http://a.com/1", "http://a.com/2", "http://a.com/3"}, out[0].AffectedURLs)
}

func TestCollapseByRule_DeduplicatesURLs(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "http://a.com/", result.High),
		makeF("R1", "http://a.com/", result.High),
	}
	out := collapseByRule(fs)
	require.Len(t, out, 1)
	assert.Len(t, out[0].AffectedURLs, 1)
}

func TestCollapseByRule_PreservesRuleOrder(t *testing.T) {
	fs := []result.Finding{
		makeF("R2", "http://a.com/2", result.Medium),
		makeF("R1", "http://a.com/1", result.High),
		makeF("R3", "http://a.com/3", result.Low),
	}
	out := collapseByRule(fs)
	require.Len(t, out, 3)
	assert.Equal(t, "R2", out[0].RuleID)
	assert.Equal(t, "R1", out[1].RuleID)
	assert.Equal(t, "R3", out[2].RuleID)
}

func TestCollapseByRule_MultipleRulesEachCollapsed(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "http://a.com/1", result.High),
		makeF("R2", "http://b.com/1", result.Medium),
		makeF("R1", "http://a.com/2", result.High),
		makeF("R2", "http://b.com/2", result.Medium),
	}
	out := collapseByRule(fs)
	require.Len(t, out, 2)
	assert.Len(t, out[0].AffectedURLs, 2)
	assert.Len(t, out[1].AffectedURLs, 2)
}

// ── filterBySeverity ─────────────────────────────────────────────────────────

func TestFilterBySeverity_UnknownSeverityReturnsError(t *testing.T) {
	_, err := filterBySeverity(nil, "banana")
	assert.Error(t, err)
}

func TestFilterBySeverity_InformationalKeepsAll(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "u", result.Informational),
		makeF("R2", "u", result.Low),
		makeF("R3", "u", result.Critical),
	}
	out, err := filterBySeverity(fs, "informational")
	require.NoError(t, err)
	assert.Len(t, out, 3)
}

func TestFilterBySeverity_HighFiltersLower(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "u", result.Informational),
		makeF("R2", "u", result.Low),
		makeF("R3", "u", result.Medium),
		makeF("R4", "u", result.High),
		makeF("R5", "u", result.Critical),
	}
	out, err := filterBySeverity(fs, "high")
	require.NoError(t, err)
	assert.Len(t, out, 2)
	for _, f := range out {
		assert.True(t, f.Severity == result.High || f.Severity == result.Critical)
	}
}

func TestFilterBySeverity_CriticalKeepsOnlyCritical(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "u", result.High),
		makeF("R2", "u", result.Critical),
	}
	out, err := filterBySeverity(fs, "critical")
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, result.Critical, out[0].Severity)
}

func TestFilterBySeverity_EmptyInput(t *testing.T) {
	out, err := filterBySeverity(nil, "medium")
	require.NoError(t, err)
	assert.Empty(t, out)
}

// ── buildSummary ──────────────────────────────────────────────────────────────

func TestBuildSummary_Empty(t *testing.T) {
	s := buildSummary(nil)
	assert.Equal(t, result.Summary{}, s)
}

func TestBuildSummary_CountsAllSeverities(t *testing.T) {
	fs := []result.Finding{
		makeF("R1", "u", result.Critical),
		makeF("R2", "u", result.Critical),
		makeF("R3", "u", result.High),
		makeF("R4", "u", result.Medium),
		makeF("R5", "u", result.Medium),
		makeF("R6", "u", result.Low),
		makeF("R7", "u", result.Informational),
		makeF("R8", "u", result.Informational),
		makeF("R9", "u", result.Informational),
	}
	s := buildSummary(fs)
	assert.Equal(t, 2, s.Critical)
	assert.Equal(t, 1, s.High)
	assert.Equal(t, 2, s.Medium)
	assert.Equal(t, 1, s.Low)
	assert.Equal(t, 3, s.Informational)
}

// ── checkFailOn ───────────────────────────────────────────────────────────────

func TestCheckFailOn_UnknownSeverityReturnsError(t *testing.T) {
	err := checkFailOn("unknown", result.Summary{})
	assert.Error(t, err)
}

func TestCheckFailOn_NoFindingsNoError(t *testing.T) {
	assert.NoError(t, checkFailOn("high", result.Summary{}))
}

func TestCheckFailOn_FailsOnMatchingLevel(t *testing.T) {
	s := result.Summary{High: 1}
	assert.Error(t, checkFailOn("high", s))
}

func TestCheckFailOn_FailsOnHigherLevel(t *testing.T) {
	s := result.Summary{Critical: 1}
	assert.Error(t, checkFailOn("high", s))
}

func TestCheckFailOn_DoesNotFailOnLowerLevel(t *testing.T) {
	s := result.Summary{Low: 5, Medium: 2}
	assert.NoError(t, checkFailOn("high", s))
}

func TestCheckFailOn_LowThresholdFailsOnMedium(t *testing.T) {
	s := result.Summary{Medium: 1}
	assert.Error(t, checkFailOn("low", s))
}

func TestCheckFailOn_CriticalThresholdIgnoresHigh(t *testing.T) {
	s := result.Summary{High: 10, Medium: 5}
	assert.NoError(t, checkFailOn("critical", s))
}
