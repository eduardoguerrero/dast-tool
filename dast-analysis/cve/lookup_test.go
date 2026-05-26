package cve

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── parseSemver ───────────────────────────────────────────────────────────────

func TestParseSemver_FullVersion(t *testing.T) {
	v, ok := parseSemver("2.4.49")
	require.True(t, ok)
	assert.Equal(t, semver{2, 4, 49}, v)
}

func TestParseSemver_TwoPartVersion(t *testing.T) {
	v, ok := parseSemver("1.20")
	require.True(t, ok)
	assert.Equal(t, semver{1, 20, 0}, v)
}

func TestParseSemver_SinglePartReturnsFalse(t *testing.T) {
	_, ok := parseSemver("2")
	assert.False(t, ok)
}

func TestParseSemver_EmptyStringReturnsFalse(t *testing.T) {
	_, ok := parseSemver("")
	assert.False(t, ok)
}

func TestParseSemver_NonNumericReturnsFalse(t *testing.T) {
	_, ok := parseSemver("a.b.c")
	assert.False(t, ok)
}

func TestParseSemver_FourPartVersionReturnsFalse(t *testing.T) {
	// SplitN(v, ".", 3) makes the third segment "3.4", failing Atoi
	_, ok := parseSemver("1.2.3.4")
	assert.False(t, ok)
}

// ── semver.lt ─────────────────────────────────────────────────────────────────

func TestSemverLt_MajorDiffers(t *testing.T) {
	assert.True(t, semver{1, 0, 0}.lt(semver{2, 0, 0}))
	assert.False(t, semver{2, 0, 0}.lt(semver{1, 0, 0}))
}

func TestSemverLt_MinorDiffers(t *testing.T) {
	assert.True(t, semver{1, 4, 0}.lt(semver{1, 5, 0}))
	assert.False(t, semver{1, 5, 0}.lt(semver{1, 4, 0}))
}

func TestSemverLt_PatchDiffers(t *testing.T) {
	assert.True(t, semver{2, 4, 48}.lt(semver{2, 4, 49}))
	assert.False(t, semver{2, 4, 49}.lt(semver{2, 4, 48}))
}

func TestSemverLt_EqualIsFalse(t *testing.T) {
	assert.False(t, semver{1, 2, 3}.lt(semver{1, 2, 3}))
}

// ── semver.eq ─────────────────────────────────────────────────────────────────

func TestSemverEq_Equal(t *testing.T) {
	assert.True(t, semver{6, 0, 0}.eq(semver{6, 0, 0}))
}

func TestSemverEq_MajorDiffers(t *testing.T) {
	assert.False(t, semver{6, 0, 0}.eq(semver{7, 0, 0}))
}

func TestSemverEq_PatchDiffers(t *testing.T) {
	assert.False(t, semver{1, 2, 3}.eq(semver{1, 2, 4}))
}

// ── parseTech ─────────────────────────────────────────────────────────────────

func TestParseTech_Versioned(t *testing.T) {
	p, v, ok := parseTech("Apache/2.4.49")
	require.True(t, ok)
	assert.Equal(t, "apache", p)
	assert.Equal(t, "2.4.49", v)
}

func TestParseTech_NormalizesProductToLower(t *testing.T) {
	p, _, ok := parseTech("NGINX/1.20.1")
	require.True(t, ok)
	assert.Equal(t, "nginx", p)
}

func TestParseTech_NoSlashReturnsFalse(t *testing.T) {
	_, _, ok := parseTech("Java")
	assert.False(t, ok)
}

func TestParseTech_EmptyStringReturnsFalse(t *testing.T) {
	_, _, ok := parseTech("")
	assert.False(t, ok)
}

func TestParseTech_PreservesVersionCase(t *testing.T) {
	_, v, ok := parseTech("Apache/2.4.49")
	require.True(t, ok)
	assert.Equal(t, "2.4.49", v)
}

// ── Check ─────────────────────────────────────────────────────────────────────

func TestCheck_NoVersionedTech(t *testing.T) {
	out := Check("http://example.com", []string{"Java", "PHP"})
	assert.Empty(t, out)
}

func TestCheck_Apache2449ReturnsCriticalCVEs(t *testing.T) {
	out := Check("http://example.com", []string{"Apache/2.4.49"})
	ids := make([]string, len(out))
	for i, f := range out {
		ids[i] = f.RuleID
	}
	assert.Contains(t, ids, "CVE-2021-41773")
	assert.Contains(t, ids, "CVE-2021-42013")
}

func TestCheck_Apache2466ReturnsThreeCVEs(t *testing.T) {
	out := Check("http://example.com", []string{"Apache/2.4.66"})
	ids := make([]string, len(out))
	for i, f := range out {
		ids[i] = f.RuleID
	}
	assert.Contains(t, ids, "CVE-2026-23918")
	assert.Contains(t, ids, "CVE-2026-24072")
	assert.Contains(t, ids, "CVE-2026-33006")
	assert.Len(t, out, 3)
}

func TestCheck_Apache2467NoCVEs(t *testing.T) {
	out := Check("http://example.com", []string{"Apache/2.4.67"})
	assert.Empty(t, out)
}

func TestCheck_IIS6ReturnsWebDAVCVE(t *testing.T) {
	out := Check("http://iis.example.com", []string{"IIS/6.0.0"})
	require.Len(t, out, 1)
	assert.Equal(t, "CVE-2017-7269", out[0].RuleID)
}

func TestCheck_IIS7NoCVE(t *testing.T) {
	out := Check("http://iis.example.com", []string{"IIS/7.0.0"})
	assert.Empty(t, out)
}

func TestCheck_Tomcat9_0_30MatchesGhostcat(t *testing.T) {
	out := Check("http://tc.example.com", []string{"Tomcat/9.0.30"})
	ids := make([]string, len(out))
	for i, f := range out {
		ids[i] = f.RuleID
	}
	assert.Contains(t, ids, "CVE-2020-1938")
}

func TestCheck_Tomcat9_0_31NotVulnerableToGhostcat(t *testing.T) {
	out := Check("http://tc.example.com", []string{"Tomcat/9.0.31"})
	for _, f := range out {
		assert.NotEqual(t, "CVE-2020-1938", f.RuleID)
	}
}

func TestCheck_DeduplicatesAcrossMultipleTechEntries(t *testing.T) {
	out := Check("http://example.com", []string{"Apache/2.4.66", "apache/2.4.66"})
	ids := make(map[string]int)
	for _, f := range out {
		ids[f.RuleID]++
	}
	for id, count := range ids {
		assert.Equal(t, 1, count, "duplicate CVE %s", id)
	}
}

func TestCheck_FindingsHaveTargetSet(t *testing.T) {
	target := "http://example.com"
	out := Check(target, []string{"Apache/2.4.66"})
	for _, f := range out {
		assert.Equal(t, target, f.Target)
	}
}

func TestCheck_EmptyTechList(t *testing.T) {
	out := Check("http://example.com", nil)
	assert.Empty(t, out)
}
