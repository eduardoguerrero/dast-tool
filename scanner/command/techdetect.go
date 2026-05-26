package command

import (
	"context"
	"crypto/tls"
	"net/http"
	"regexp"
	"strings"
	"time"

	"dast-tool/dast-analysis/result"
)

var serverVersionRe = regexp.MustCompile(`/(\d+\.\d+(?:\.\d+)?)`)

var (
	techExtPatterns = []struct {
		re   *regexp.Regexp
		tech []string
	}{
		{regexp.MustCompile(`\.php["'?\s#/]|\.php$|action=["'][^"']*\.php`), []string{"PHP"}},
		{regexp.MustCompile(`\.asp["'?\s#/]|\.aspx["'?\s#/]`), []string{"ASP.NET", ".NET"}},
		{regexp.MustCompile(`\.jsp["'?\s#/]`), []string{"Java"}},
	}
	techMetaRe = regexp.MustCompile(`<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
)

func detectTech(ctx context.Context, targetURL string) []string {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec — tech detection only, not a secure channel
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; dast-tool/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var tech []string
	add := func(t string) {
		for _, existing := range tech {
			if existing == t {
				return
			}
		}
		tech = append(tech, t)
	}

	if server := resp.Header.Get("Server"); server != "" {
		s := strings.ToLower(server)
		matched := false

		versioned := func(name string) string {
			if m := serverVersionRe.FindStringSubmatch(server); len(m) > 1 {
				return name + "/" + m[1]
			}
			return name
		}

		switch {
		// coyote and tomcat before apache: both headers contain "apache"
		case strings.Contains(s, "coyote"):
			// Apache-Coyote/1.1 is Tomcat's HTTP connector (pre-8.0); "1.1" is the HTTP
			// protocol version, not the Tomcat version — don't extract it.
			add("Tomcat")
			add("Java")
			matched = true
		case strings.Contains(s, "tomcat"):
			add(versioned("Tomcat"))
			add("Java")
			matched = true
		case strings.Contains(s, "apache"):
			add(versioned("Apache"))
			matched = true
		case strings.Contains(s, "nginx"):
			add(versioned("Nginx"))
			matched = true
		case strings.Contains(s, "iis"):
			add(versioned("IIS"))
			matched = true
		case strings.Contains(s, "caddy"):
			add(versioned("Caddy"))
			matched = true
		case strings.Contains(s, "lighttpd"):
			add(versioned("Lighttpd"))
			matched = true
		case strings.Contains(s, "gunicorn"):
			add(versioned("Gunicorn"))
			add("Python")
			matched = true
		case strings.Contains(s, "jetty"):
			add(versioned("Jetty"))
			add("Java")
			matched = true
		case strings.Contains(s, "werkzeug"):
			add(versioned("Werkzeug"))
			add("Python")
			matched = true
		case strings.Contains(s, "kestrel"):
			add(versioned("Kestrel"))
			add(".NET")
			matched = true
		case strings.Contains(s, "openresty"):
			add(versioned("OpenResty"))
			matched = true
		case strings.Contains(s, "node"):
			add(versioned("Node.js"))
			matched = true
		}
		if !matched && server != "" {
			add("Server: " + server)
		}
	}

	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		x := strings.ToLower(xpb)
		switch {
		case strings.Contains(x, "php"):
			add("PHP")
		case strings.Contains(x, "asp.net"):
			add("ASP.NET")
			add(".NET")
		case strings.Contains(x, "express"):
			add("Express")
			add("Node.js")
		case strings.Contains(x, "next.js"):
			add("Next.js")
			add("Node.js")
		case strings.Contains(x, "django"):
			add("Django")
			add("Python")
		case strings.Contains(x, "rails"):
			add("Ruby on Rails")
			add("Ruby")
		}
		if strings.HasPrefix(strings.ToLower(xpb), "php/") {
			add("PHP")
		}
	}

	if resp.Header.Get("X-AspNet-Version") != "" || resp.Header.Get("X-AspNetMvc-Version") != "" {
		add("ASP.NET")
		add(".NET")
	}

	if gen := resp.Header.Get("X-Generator"); gen != "" {
		add(gen)
	}
	if resp.Header.Get("X-Drupal-Cache") != "" || resp.Header.Get("X-Drupal-Dynamic-Cache") != "" {
		add("Drupal")
		add("PHP")
	}
	if resp.Header.Get("X-Pingback") != "" {
		add("WordPress")
		add("PHP")
	}

	for _, c := range resp.Cookies() {
		name := strings.ToLower(c.Name)
		switch {
		case name == "phpsessid":
			add("PHP")
		case name == "jsessionid":
			add("Java")
		case strings.HasPrefix(name, "asp.net_sessionid"):
			add("ASP.NET")
			add(".NET")
		case name == "rack.session" || name == "_session_id":
			add("Ruby on Rails")
			add("Ruby")
		case name == "laravel_session":
			add("Laravel")
			add("PHP")
		case name == "django_session" || name == "sessionid":
			add("Django")
			add("Python")
		}
	}
	for _, raw := range resp.Header["Set-Cookie"] {
		rl := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(rl, "phpsessid="):
			add("PHP")
		case strings.HasPrefix(rl, "jsessionid="):
			add("Java")
		case strings.HasPrefix(rl, "laravel_session="):
			add("Laravel")
			add("PHP")
		}
	}

	if finalPath := resp.Request.URL.Path; finalPath != "" {
		fp := strings.ToLower(finalPath)
		switch {
		case strings.Contains(fp, ".php"):
			add("PHP")
		case strings.Contains(fp, ".asp"):
			add("ASP.NET")
			add(".NET")
		case strings.Contains(fp, ".jsp"):
			add("Java")
		}
	}

	body := make([]byte, 8192)
	n, _ := resp.Body.Read(body)
	bodyStr := strings.ToLower(string(body[:n]))

	bodyPatterns := []struct {
		pattern string
		tech     []string
	}{
		{"wp-content/", []string{"WordPress", "PHP"}},
		{"wp-json/", []string{"WordPress", "PHP"}},
		{"joomla", []string{"Joomla", "PHP"}},
		{"drupal.js", []string{"Drupal", "PHP"}},
		{"django", []string{"Django", "Python"}},
		{"react", []string{"React"}},
		{"vue.js", []string{"Vue.js"}},
		{"angular", []string{"Angular"}},
		{"next/static", []string{"Next.js", "Node.js"}},
		{"nuxt", []string{"Nuxt.js", "Node.js"}},
		{"laravel", []string{"Laravel", "PHP"}},
		{"rails", []string{"Ruby on Rails", "Ruby"}},
		{"spring", []string{"Spring", "Java"}},
		{"__next", []string{"Next.js", "Node.js"}},
	}
	for _, p := range bodyPatterns {
		if strings.Contains(bodyStr, p.pattern) {
			for _, t := range p.tech {
				add(t)
			}
		}
	}

	for _, ep := range techExtPatterns {
		if ep.re.MatchString(bodyStr) {
			for _, t := range ep.tech {
				add(t)
			}
		}
	}

	if m := techMetaRe.FindStringSubmatch(bodyStr); len(m) > 1 {
		gen := strings.TrimSpace(m[1])
		if gen != "" {
			add(gen)
		}
	}

	return tech
}

// mergeTechFromFindings appends any versioned server strings found in ZAP finding
// evidence (e.g. "Apache/2.4.66" from rule 10036) to the initial tech list.
// This covers servers discovered mid-scan that were not the initial target host.
func mergeTechFromFindings(tech []string, findings []result.Finding) []string {
	seen := make(map[string]bool, len(tech))
	for _, t := range tech {
		seen[t] = true
	}
	out := append([]string(nil), tech...)
	for _, f := range findings {
		if f.Evidence == "" {
			continue
		}
		// Only accept values that look like a versioned server banner: "Product/Version"
		if serverVersionRe.MatchString(f.Evidence) && !strings.Contains(f.Evidence, " ") {
			if !seen[f.Evidence] {
				seen[f.Evidence] = true
				out = append(out, f.Evidence)
			}
		}
	}
	return out
}
