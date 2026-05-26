package result

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ── riskCodeToSeverity ────────────────────────────────────────────────────────

func TestRiskCodeToSeverity(t *testing.T) {
	tests := []struct {
		code string
		want Severity
	}{
		{"3", High},
		{"2", Medium},
		{"1", Low},
		{"0", Informational},
		{"", Informational},
		{"99", Informational},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, riskCodeToSeverity(tc.code), "code=%q", tc.code)
	}
}

// ── translateConfidence ───────────────────────────────────────────────────────

func TestTranslateConfidence(t *testing.T) {
	tests := []struct {
		conf string
		want Confidence
	}{
		{"3", HighConfidence},
		{"2", MediumConfidence},
		{"1", LowConfidence},
		{"0", LowConfidence},
		{"", LowConfidence},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, translateConfidence(tc.conf), "conf=%q", tc.conf)
	}
}

// ── deriveID ──────────────────────────────────────────────────────────────────

func TestDeriveID_Deterministic(t *testing.T) {
	id1 := deriveID("R1", "http://example.com", "evidence")
	id2 := deriveID("R1", "http://example.com", "evidence")
	assert.Equal(t, id1, id2)
}

func TestDeriveID_DifferentInputsDifferentIDs(t *testing.T) {
	a := deriveID("R1", "http://a.com", "e")
	b := deriveID("R1", "http://b.com", "e")
	c := deriveID("R2", "http://a.com", "e")
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, c)
}

func TestDeriveID_HexFormat(t *testing.T) {
	id := deriveID("R1", "http://example.com", "e")
	assert.Len(t, id, 16)
	assert.Regexp(t, `^[0-9a-f]+$`, id)
}

// ── cleanTitle ────────────────────────────────────────────────────────────────

func TestCleanTitle_RemovesHTMLTags(t *testing.T) {
	assert.Equal(t, "SQL Injection", cleanTitle("<p>SQL Injection</p>"))
}

func TestCleanTitle_CollapsesWhitespace(t *testing.T) {
	assert.Equal(t, "Cross-Site Scripting", cleanTitle("Cross-Site   Scripting"))
}

func TestCleanTitle_NormalizesNewlines(t *testing.T) {
	assert.Equal(t, "A B", cleanTitle("A\nB"))
}

func TestCleanTitle_PlainTextUnchanged(t *testing.T) {
	assert.Equal(t, "Missing Anti-CSRF Tokens", cleanTitle("Missing Anti-CSRF Tokens"))
}

func TestCleanTitle_EmptyString(t *testing.T) {
	assert.Equal(t, "", cleanTitle(""))
}

func TestCleanTitle_OnlyHTMLReturnsEmpty(t *testing.T) {
	assert.Equal(t, "", cleanTitle("<b></b>"))
}

// ── extractReferences ─────────────────────────────────────────────────────────

func TestExtractReferences_CWE(t *testing.T) {
	refs := extractReferences("<p>CWE-89</p>")
	assert.Contains(t, refs, "CWE-89")
}

func TestExtractReferences_MultiCWE(t *testing.T) {
	refs := extractReferences("CWE-89 and CWE-564")
	assert.Contains(t, refs, "CWE-89")
	assert.Contains(t, refs, "CWE-564")
}

func TestExtractReferences_OWASP(t *testing.T) {
	refs := extractReferences("A01:2021 Top 10")
	assert.Contains(t, refs, "OWASP-A01:2021")
}

func TestExtractReferences_WASC(t *testing.T) {
	refs := extractReferences("WASC-19 SQL Injection")
	assert.Contains(t, refs, "WASC-19")
}

func TestExtractReferences_Deduplicates(t *testing.T) {
	refs := extractReferences("CWE-89 and CWE-89 again")
	count := 0
	for _, r := range refs {
		if r == "CWE-89" {
			count++
		}
	}
	assert.Equal(t, 1, count)
}

func TestExtractReferences_EmptyInputReturnsNil(t *testing.T) {
	assert.Nil(t, extractReferences(""))
}

func TestExtractReferences_NoMatchReturnsNil(t *testing.T) {
	assert.Nil(t, extractReferences("nothing interesting here"))
}

// ── buildTags ─────────────────────────────────────────────────────────────────

func TestBuildTags_AddsCWEAndWASC(t *testing.T) {
	tags := buildTags("89", "19", nil)
	assert.Contains(t, tags, "CWE-89")
	assert.Contains(t, tags, "WASC-19")
}

func TestBuildTags_SkipsMinusOne(t *testing.T) {
	tags := buildTags("-1", "-1", nil)
	assert.Empty(t, tags)
}

func TestBuildTags_SkipsEmptyIDs(t *testing.T) {
	tags := buildTags("", "", nil)
	assert.Empty(t, tags)
}

func TestBuildTags_AddsOWASPFromRefs(t *testing.T) {
	refs := []string{"OWASP-A01:2021", "CWE-89"}
	tags := buildTags("", "", refs)
	assert.Contains(t, tags, "OWASP-A01:2021")
	assert.NotContains(t, tags, "CWE-89")
}

func TestBuildTags_DeduplicatesOWASP(t *testing.T) {
	refs := []string{"OWASP-A01:2021"}
	tags := buildTags("", "", refs)
	count := 0
	for _, t := range tags {
		if t == "OWASP-A01:2021" {
			count++
		}
	}
	assert.Equal(t, 1, count)
}

// ── truncateEvidence ──────────────────────────────────────────────────────────

func TestTruncateEvidence_ShortStringUnchanged(t *testing.T) {
	s := "short evidence"
	assert.Equal(t, s, truncateEvidence(s))
}

func TestTruncateEvidence_ExactLimitUnchanged(t *testing.T) {
	s := strings.Repeat("a", maxEvidenceBytes)
	assert.Equal(t, s, truncateEvidence(s))
}

func TestTruncateEvidence_OverLimitTruncated(t *testing.T) {
	s := strings.Repeat("a", maxEvidenceBytes+10)
	out := truncateEvidence(s)
	assert.True(t, strings.HasSuffix(out, "…"))
	assert.Equal(t, maxEvidenceBytes+len("…"), len(out))
}

func TestTruncateEvidence_EmptyString(t *testing.T) {
	assert.Equal(t, "", truncateEvidence(""))
}
