package idor

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dast-tool/dast-analysis/result"
	"dast-tool/dast-analysis/scan"
)

// paramPattern matches query parameter names that typically reference object IDs.
// Covers common English and Spanish naming conventions.
var paramPattern = regexp.MustCompile(
	`(?i)^(id|user_?id|userid|user|uid|` +
		`account_?id|accountid|account|list_?accounts|` +
		`profile_?id|profileid|profile|` +
		`order_?id|orderid|order|` +
		`customer_?id|customerid|customer|` +
		`document_?id|documentid|doc_?id|docid|` +
		`record_?id|recordid|record|` +
		`item_?id|itemid|item|` +
		`object_?id|objectid|` +
		`post_?id|postid|post|` +
		`ticket_?id|ticketid|ticket|` +
		`invoice_?id|invoiceid|invoice|` +
		`usuario_?id|usuarioid|usuario|id_?usuario|` +
		`cuenta_?id|cuentaid|cuenta|id_?cuenta|` +
		`perfil_?id|perfilid|perfil|id_?perfil|` +
		`pedido_?id|pedidoid|pedido|id_?pedido|` +
		`documento_?id|documentoid|documento|id_?documento)$`,
)

var numericRe = regexp.MustCompile(`^\d+$`)

type probeResult struct {
	status int
	body   []byte
}

// Candidates returns deduplicated "host/path?param=value" strings for every
// URL+parameter combination that matches the IDOR pattern and has a numeric
// value. Useful for preview logging before running the full probe.
func Candidates(urls []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, rawURL := range urls {
		u, err := url.Parse(rawURL)
		if err != nil || u.RawQuery == "" {
			continue
		}
		for param, values := range u.Query() {
			if !paramPattern.MatchString(param) {
				continue
			}
			if len(values) == 0 || !numericRe.MatchString(values[0]) {
				continue
			}
			key := u.Host + u.Path + "?" + strings.ToLower(param)
			if !seen[key] {
				seen[key] = true
				out = append(out, u.Host+u.Path+"?"+param+"="+values[0])
			}
		}
	}
	return out
}

// Check probes every URL in urls for IDOR via numeric GET parameters.
// Only runs when auth credentials are present (bearer token or cookies).
// Returns a finding for each parameter that appears to expose another object
// when the ID value is changed by ±1.
func Check(target string, urls []string, auth scan.AuthConfig) []result.Finding {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var findings []result.Finding
	seen := make(map[string]bool)

	for _, rawURL := range urls {
		u, err := url.Parse(rawURL)
		if err != nil || u.RawQuery == "" {
			continue
		}

		for param, values := range u.Query() {
			if !paramPattern.MatchString(param) {
				continue
			}
			if len(values) == 0 || !numericRe.MatchString(values[0]) {
				continue
			}

			dedupeKey := u.Host + u.Path + "?" + strings.ToLower(param)
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true

			origID, _ := strconv.Atoi(values[0])

			origResp := probe(client, rawURL, auth)
			if origResp == nil || origResp.status != http.StatusOK || len(origResp.body) < 50 {
				continue
			}

			for _, delta := range []int{1, -1} {
				newID := origID + delta
				if newID <= 0 {
					continue
				}
				probedURL := replaceParam(u, param, strconv.Itoa(newID))
				altResp := probe(client, probedURL, auth)
				if altResp != nil && isIDOR(origResp, altResp) {
					findings = append(findings, makeFinding(
						target, rawURL, probedURL, param, values[0], strconv.Itoa(newID),
					))
					break
				}
			}
		}
	}
	return findings
}

func probe(client *http.Client, rawURL string, auth scan.AuthConfig) *probeResult {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	if auth.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+auth.BearerToken)
	}
	for _, h := range auth.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}
	if len(auth.Cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(auth.Cookies, "; "))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	return &probeResult{status: resp.StatusCode, body: body}
}

// isIDOR returns true when both responses are 200, the bodies are non-trivially
// different, and have a similar size (same template, different data).
func isIDOR(orig, alt *probeResult) bool {
	if alt.status != http.StatusOK {
		return false
	}
	if len(alt.body) < 50 {
		return false
	}
	if string(orig.body) == string(alt.body) {
		return false
	}
	ratio := float64(len(alt.body)) / float64(len(orig.body))
	return ratio >= 0.2 && ratio <= 5.0
}

func replaceParam(u *url.URL, param, newValue string) string {
	q := u.Query()
	q.Set(param, newValue)
	copy := *u
	copy.RawQuery = q.Encode()
	return copy.String()
}

func makeFinding(target, origURL, probedURL, param, origID, altID string) result.Finding {
	h := sha256.Sum256([]byte("IDOR|" + origURL + "|" + param))
	return result.Finding{
		ID:           fmt.Sprintf("%x", h[:8]),
		RuleID:       "IDOR-GET-001",
		Title:        fmt.Sprintf("Possible IDOR — parameter %q exposes object by ID", param),
		Severity:     result.High,
		Confidence:   result.MediumConfidence,
		Target:       origURL,
		AffectedURLs: []string{origURL},
		Method:       "GET",
		Parameter:    param,
		Attack:       fmt.Sprintf("%s=%s → probed %s=%s", param, origID, param, altID),
		Evidence:     fmt.Sprintf("GET %s → 200; GET %s → 200 (different body)", origURL, probedURL),
		Description: "A numeric URL parameter appears to reference an object by a sequential ID " +
			"without proper authorization checks. Changing the value to a neighboring ID returned " +
			"a valid 200 response with different content, suggesting another user's data may be " +
			"accessible without ownership verification.",
		Solution: "Enforce server-side authorization on every object access: verify the " +
			"authenticated user owns or has permission to view the requested resource. " +
			"Consider using non-sequential identifiers (UUIDs) in addition to access controls.",
		References: []string{
			"https://portswigger.net/web-security/access-control/idor",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
			"https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
		},
		Tags:         []string{"IDOR", "CWE-639", "access-control", "authorization"},
		DiscoveredAt: time.Now().UTC(),
	}
}
