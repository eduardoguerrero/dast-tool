package result

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type zapReport struct {
	Site []zapSite `json:"site"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Alerts []zapAlert `json:"alerts"`
}

type zapAlert struct {
	PluginID   string        `json:"pluginid"`
	Name       string        `json:"name"`
	RiskCode   string        `json:"riskcode"`
	Confidence string        `json:"confidence"`
	Desc       string        `json:"desc"`
	OtherInfo  string        `json:"otherinfo"`
	Solution   string        `json:"solution"`
	Reference  string        `json:"reference"`
	CWEID      string        `json:"cweid"`
	WASCID     string        `json:"wascid"`
	Instances  []zapInstance `json:"instances"`
}

type zapInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Attack   string `json:"attack"`
	Evidence string `json:"evidence"`
}

func riskCodeToSeverity(code string) Severity {
	switch code {
	case "3":
		return High
	case "2":
		return Medium
	case "1":
		return Low
	default:
		return Informational
	}
}

func translateConfidence(conf string) Confidence {
	switch conf {
	case "3":
		return HighConfidence
	case "2":
		return MediumConfidence
	default:
		return LowConfidence
	}
}

func deriveID(ruleID, target, evidence string) string {
	h := sha256.Sum256([]byte(ruleID + "|" + target + "|" + evidence))
	return fmt.Sprintf("%x", h[:8])
}

func cleanTitle(title string) string {
	re := regexp.MustCompile(`<[^>]+>`)
	clean := re.ReplaceAllString(title, "")
	clean = strings.Join(strings.Fields(clean), " ")
	return strings.TrimSpace(clean)
}

func extractReferences(refHTML string) []string {
	var refs []string
	seen := make(map[string]bool)

	cweRe := regexp.MustCompile(`CWE-(\d+)`)
	for _, m := range cweRe.FindAllString(refHTML, -1) {
		if !seen[m] {
			refs = append(refs, m)
			seen[m] = true
		}
	}

	owaspRe := regexp.MustCompile(`A\d{2}:\d{4}`)
	for _, m := range owaspRe.FindAllString(refHTML, -1) {
		ref := "OWASP-" + m
		if !seen[ref] {
			refs = append(refs, ref)
			seen[ref] = true
		}
	}

	wascRe := regexp.MustCompile(`WASC-(\d+)`)
	for _, m := range wascRe.FindAllString(refHTML, -1) {
		if !seen[m] {
			refs = append(refs, m)
			seen[m] = true
		}
	}

	if len(refs) == 0 {
		return nil
	}
	return refs
}

func buildTags(cweid, wascid string, refs []string) []string {
	var tags []string
	if cweid != "" && cweid != "-1" {
		tags = append(tags, "CWE-"+cweid)
	}
	if wascid != "" && wascid != "-1" {
		tags = append(tags, "WASC-"+wascid)
	}
	for _, r := range refs {
		if strings.HasPrefix(r, "OWASP-") && !slices.Contains(tags, r) {
			tags = append(tags, r)
		}
	}
	return tags
}

const maxEvidenceBytes = 4096

func truncateEvidence(e string) string {
	if len(e) > maxEvidenceBytes {
		return e[:maxEvidenceBytes] + "…"
	}
	return e
}
