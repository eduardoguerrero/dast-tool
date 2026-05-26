package cve

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"time"

	"dast-tool/dast-analysis/result"
)

type semver struct{ major, minor, patch int }

func parseSemver(v string) (semver, bool) {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return semver{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return semver{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return semver{}, false
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil {
			return semver{}, false
		}
	}
	return semver{major, minor, patch}, true
}

func (a semver) lt(b semver) bool {
	if a.major != b.major {
		return a.major < b.major
	}
	if a.minor != b.minor {
		return a.minor < b.minor
	}
	return a.patch < b.patch
}

func (a semver) eq(b semver) bool {
	return a.major == b.major && a.minor == b.minor && a.patch == b.patch
}

type cveEntry struct {
	ID          string
	Title       string
	Description string
	Solution    string
	Severity    result.Severity
	References  []string
	Tags        []string
	Affects     func(product, version string) bool
}

func (e cveEntry) toFinding(target string) result.Finding {
	h := sha256.Sum256([]byte(e.ID + "|" + target))
	return result.Finding{
		ID:           fmt.Sprintf("%x", h[:8]),
		RuleID:       e.ID,
		Title:        fmt.Sprintf("%s (%s)", e.Title, e.ID),
		Severity:     e.Severity,
		Confidence:   result.HighConfidence,
		Target:       target,
		Description:  e.Description,
		Solution:     e.Solution,
		References:   e.References,
		Tags:         e.Tags,
		DiscoveredAt: time.Now().UTC(),
	}
}

// database is the static CVE map keyed by product/version.
// Only covers CVEs with public exploits or critical CVSS scores to avoid noise.
var database = []cveEntry{
	// ── Apache HTTP Server ────────────────────────────────────────────────────
	{
		ID:          "CVE-2021-41773",
		Title:       "Apache HTTP Server 2.4.49 Path Traversal and RCE",
		Description: "A path traversal and remote code execution flaw in Apache HTTP Server 2.4.49 allows an attacker to map URLs to files outside the document root. If CGI scripts are enabled, arbitrary code execution is possible. Actively exploited in the wild (CVSS 9.8).",
		Solution:    "Upgrade to Apache HTTP Server 2.4.51 or later immediately.",
		Severity:    result.Critical,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
			"https://httpd.apache.org/security/vulnerabilities_24.html",
			"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		},
		Tags: []string{"CVE", "CWE-22", "path-traversal", "rce"},
		Affects: func(product, version string) bool {
			return strings.EqualFold(product, "apache") && version == "2.4.49"
		},
	},
	{
		ID:          "CVE-2021-42013",
		Title:       "Apache HTTP Server 2.4.49-2.4.50 Path Traversal Bypass and RCE",
		Description: "An incomplete fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 still allows path traversal attacks via URL-encoded path separators. Remote code execution is possible if mod_cgi is enabled (CVSS 9.8).",
		Solution:    "Upgrade to Apache HTTP Server 2.4.51 or later immediately.",
		Severity:    result.Critical,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
			"https://httpd.apache.org/security/vulnerabilities_24.html",
		},
		Tags: []string{"CVE", "CWE-22", "path-traversal", "rce"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "apache") {
				return false
			}
			return version == "2.4.49" || version == "2.4.50"
		},
	},
	{
		ID:          "CVE-2021-40438",
		Title:       "Apache HTTP Server mod_proxy SSRF",
		Description: "A crafted request URI-path can cause mod_proxy to forward the request to an origin server chosen by the attacker, enabling Server-Side Request Forgery (SSRF). Affects Apache HTTP Server before 2.4.48 (CVSS 9.0).",
		Solution:    "Upgrade to Apache HTTP Server 2.4.48 or later.",
		Severity:    result.High,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2021-40438",
			"https://httpd.apache.org/security/vulnerabilities_24.html",
		},
		Tags: []string{"CVE", "CWE-918", "ssrf"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "apache") {
				return false
			}
			v, ok := parseSemver(version)
			return ok && v.lt(semver{2, 4, 48})
		},
	},

	{
		ID:          "CVE-2026-23918",
		Title:       "Apache HTTP Server 2.4.66 HTTP/2 Double Free and Possible RCE",
		Description: "A double-free vulnerability in HTTP/2 handling in Apache HTTP Server 2.4.66 on early connection reset may allow a remote attacker to cause a crash or, potentially, execute arbitrary code. Rated Important by the Apache Security Team.",
		Solution:    "Upgrade to Apache HTTP Server 2.4.67 or later.",
		Severity:    result.High,
		References: []string{
			"https://httpd.apache.org/security/vulnerabilities_24.html",
			"https://nvd.nist.gov/vuln/detail/CVE-2026-23918",
		},
		Tags: []string{"CVE", "CWE-415", "double-free", "http2", "rce"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "apache") {
				return false
			}
			v, ok := parseSemver(version)
			return ok && v.major == 2 && v.minor == 4 && v.patch == 66
		},
	},
	{
		ID:          "CVE-2026-24072",
		Title:       "Apache HTTP Server mod_rewrite Privilege Escalation via ap_expr",
		Description: "An elevation-of-privileges vulnerability in mod_rewrite's ap_expr evaluation in Apache HTTP Server through 2.4.66 may allow local .htaccess authors to read files with the privileges of the httpd process. Rated Moderate.",
		Solution:    "Upgrade to Apache HTTP Server 2.4.67 or later.",
		Severity:    result.Medium,
		References: []string{
			"https://httpd.apache.org/security/vulnerabilities_24.html",
			"https://nvd.nist.gov/vuln/detail/CVE-2026-24072",
		},
		Tags: []string{"CVE", "CWE-269", "privilege-escalation", "mod_rewrite"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "apache") {
				return false
			}
			v, ok := parseSemver(version)
			return ok && v.major == 2 && v.minor == 4 && v.lt(semver{2, 4, 67})
		},
	},
	{
		ID:          "CVE-2026-33006",
		Title:       "Apache HTTP Server mod_auth_digest Timing Attack",
		Description: "A timing side-channel in mod_auth_digest in Apache HTTP Server through 2.4.66 allows a remote attacker to bypass Digest authentication by measuring response time differences. Rated Moderate.",
		Solution:    "Upgrade to Apache HTTP Server 2.4.67 or later. Consider migrating to stronger authentication mechanisms.",
		Severity:    result.Medium,
		References: []string{
			"https://httpd.apache.org/security/vulnerabilities_24.html",
			"https://nvd.nist.gov/vuln/detail/CVE-2026-33006",
		},
		Tags: []string{"CVE", "CWE-208", "timing-attack", "authentication-bypass"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "apache") {
				return false
			}
			v, ok := parseSemver(version)
			return ok && v.major == 2 && v.minor == 4 && v.lt(semver{2, 4, 67})
		},
	},

	// ── Apache Tomcat ─────────────────────────────────────────────────────────
	{
		ID:          "CVE-2025-24813",
		Title:       "Apache Tomcat Partial PUT Remote Code Execution",
		Description: "A partial PUT request followed by a GET on the uploaded path can lead to remote code execution if the server uses file-based session persistence and the default servlet is enabled for write. Affects Tomcat 9.x < 9.0.99, 10.1.x < 10.1.35, 11.x < 11.0.3 (CVSS 9.8).",
		Solution:    "Upgrade to Apache Tomcat 9.0.99, 10.1.35, or 11.0.3 respectively.",
		Severity:    result.Critical,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2025-24813",
			"https://lists.apache.org/thread/yn0qxy4kn5cxbn7m5zysgvfxhg4tpmcv",
		},
		Tags: []string{"CVE", "CWE-502", "rce", "deserialization"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "tomcat") {
				return false
			}
			v, ok := parseSemver(version)
			if !ok {
				return false
			}
			switch v.major {
			case 9:
				return v.lt(semver{9, 0, 99})
			case 10:
				return v.minor == 1 && v.lt(semver{10, 1, 35})
			case 11:
				return v.lt(semver{11, 0, 3})
			}
			return false
		},
	},
	{
		ID:          "CVE-2020-1938",
		Title:       "Apache Tomcat AJP File Read / Remote Code Execution (Ghostcat)",
		Description: "The AJP connector in Apache Tomcat allows an unauthenticated attacker to read any file from the web application, and to achieve remote code execution if file upload is allowed. Affects Tomcat 9.x < 9.0.31, 8.5.x < 8.5.51, 7.x < 7.0.100 (CVSS 9.8).",
		Solution:    "Upgrade to Apache Tomcat 9.0.31, 8.5.51, or 7.0.100. If AJP is unused, disable the AJP connector in server.xml.",
		Severity:    result.Critical,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
			"https://www.tenable.com/blog/cve-2020-1938-ghostcat-apache-tomcat-ajp-file-readinclusion-vulnerability-mega-thread",
		},
		Tags: []string{"CVE", "CWE-285", "ajp", "file-read", "rce"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "tomcat") {
				return false
			}
			v, ok := parseSemver(version)
			if !ok {
				return false
			}
			switch v.major {
			case 9:
				return v.lt(semver{9, 0, 31})
			case 8:
				return v.minor == 5 && v.lt(semver{8, 5, 51})
			case 7:
				return v.lt(semver{7, 0, 100})
			}
			return false
		},
	},
	{
		ID:          "CVE-2019-0232",
		Title:       "Apache Tomcat CGI Remote Code Execution (Windows)",
		Description: "When running on Windows with the CGI Servlet enabled, Apache Tomcat fails to sanitize special characters in a command line argument. An attacker can exploit this to execute arbitrary commands on the server. Affects Tomcat 9.x < 9.0.18, 8.5.x < 8.5.39, 7.x < 7.0.93 (CVSS 8.1).",
		Solution:    "Upgrade to Apache Tomcat 9.0.18, 8.5.39, or 7.0.93. Disable the CGI Servlet if not required.",
		Severity:    result.High,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2019-0232",
			"https://tomcat.apache.org/security-9.html",
		},
		Tags: []string{"CVE", "CWE-78", "rce", "cgi", "windows"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "tomcat") {
				return false
			}
			v, ok := parseSemver(version)
			if !ok {
				return false
			}
			switch v.major {
			case 9:
				return v.lt(semver{9, 0, 18})
			case 8:
				return v.minor == 5 && v.lt(semver{8, 5, 39})
			case 7:
				return v.lt(semver{7, 0, 93})
			}
			return false
		},
	},

	// ── nginx ─────────────────────────────────────────────────────────────────
	{
		ID:          "CVE-2021-23017",
		Title:       "nginx DNS Resolver Heap Buffer Overflow",
		Description: "A security issue in the nginx resolver allows a remote attacker with the ability to forge UDP packets to cause a 1-byte memory overwrite, possibly leading to crashes or code execution. Affects nginx before 1.20.1 (stable) / 1.21.0 (mainline) (CVSS 7.7).",
		Solution:    "Upgrade to nginx 1.20.1 (stable) or 1.21.0 (mainline) or later.",
		Severity:    result.High,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
			"https://nginx.org/en/security_advisories.html",
		},
		Tags: []string{"CVE", "CWE-122", "heap-overflow", "dns"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "nginx") {
				return false
			}
			v, ok := parseSemver(version)
			if !ok {
				return false
			}
			// stable branch: < 1.20.1; mainline/dev branch: < 1.21.0
			return v.lt(semver{1, 20, 1})
		},
	},
	{
		ID:          "CVE-2022-41742",
		Title:       "nginx ngx_http_mp4_module Memory Disclosure",
		Description: "A specially crafted mp4 file processed by ngx_http_mp4_module can cause the worker process to crash or disclose memory contents. Affects nginx < 1.23.2 (mainline) and < 1.22.1 (stable) (CVSS 7.1).",
		Solution:    "Upgrade to nginx 1.23.2 (mainline) or 1.22.1 (stable). If the mp4 module is unused, disable it.",
		Severity:    result.High,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2022-41742",
			"https://nginx.org/en/security_advisories.html",
		},
		Tags: []string{"CVE", "CWE-125", "memory-disclosure"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "nginx") {
				return false
			}
			v, ok := parseSemver(version)
			if !ok {
				return false
			}
			// stable < 1.22.1 or mainline < 1.23.2
			return v.lt(semver{1, 22, 1})
		},
	},

	// ── IIS ───────────────────────────────────────────────────────────────────
	{
		ID:          "CVE-2017-7269",
		Title:       "IIS 6.0 WebDAV ScStoragePathFromUrl Buffer Overflow RCE",
		Description: "A buffer overflow in the WebDAV service of IIS 6.0 allows remote attackers to execute arbitrary code via a long header in a PROPFIND request. This vulnerability is actively exploited in the wild (CVSS 9.8).",
		Solution:    "IIS 6.0 is end-of-life. Upgrade to a supported version of IIS and Windows Server. As a mitigation, disable WebDAV if not required.",
		Severity:    result.Critical,
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2017-7269",
			"https://www.rapid7.com/db/modules/exploit/windows/iis/iis_webdav_scstoragepathfromurl/",
		},
		Tags: []string{"CVE", "CWE-119", "buffer-overflow", "webdav", "rce", "eol"},
		Affects: func(product, version string) bool {
			if !strings.EqualFold(product, "iis") {
				return false
			}
			v, ok := parseSemver(version)
			return ok && v.eq(semver{6, 0, 0})
		},
	},
}

// parseTech splits a tech string like "Apache/2.4.49" into ("apache", "2.4.49", true).
// Returns ("", "", false) if no version is present.
func parseTech(tech string) (product, version string, ok bool) {
	idx := strings.IndexByte(tech, '/')
	if idx < 0 {
		return "", "", false
	}
	return strings.ToLower(tech[:idx]), tech[idx+1:], true
}

// Check looks up CVEs for each versioned technology string in tech and returns
// a finding for each match. tech entries must be in "Product/Version" form;
// entries without a version (e.g. "Java") are skipped.
func Check(target string, tech []string) []result.Finding {
	var findings []result.Finding
	seen := make(map[string]bool)

	for _, t := range tech {
		product, version, ok := parseTech(t)
		if !ok {
			continue
		}
		for _, entry := range database {
			if seen[entry.ID] {
				continue
			}
			if entry.Affects(product, version) {
				findings = append(findings, entry.toFinding(target))
				seen[entry.ID] = true
			}
		}
	}
	return findings
}
