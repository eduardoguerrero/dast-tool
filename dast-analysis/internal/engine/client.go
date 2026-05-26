package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/zaproxy/zap-api-go/zap"
)

var scannerVersion = "dev"

type Client struct {
	raw    zap.Interface
	cfg    StartupConfig
	logger zerolog.Logger
}

func NewClient(cfg StartupConfig, logger zerolog.Logger) (*Client, error) {
	raw, err := zap.NewClient(&zap.Config{
		Proxy:  fmt.Sprintf("http://127.0.0.1:%d", cfg.Port),
		APIKey: cfg.APIKey,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to scanner engine: %w", err)
	}

	c := &Client{raw: raw, cfg: cfg, logger: logger}
	if err := c.applySessionConfig(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) applySessionConfig() error {
	ua := fmt.Sprintf("dast-tool/%s", scannerVersion)

	if _, err := c.raw.Core().SetOptionDefaultUserAgent(ua); err != nil {
		return fmt.Errorf("failed to configure scanner session (set user agent): %w", err)
	}

	if _, err := c.raw.Ascan().SetOptionInjectPluginIdInHeader(false); err != nil {
		return fmt.Errorf("failed to configure scanner session (disable plugin id header): %w", err)
	}

	c.logger.Debug().Str("ua", ua).Msg("Scanner session configured")
	return nil
}

func (c *Client) StartSpider(ctx context.Context, target string) (string, error) {
	// Increase max depth from ZAP's default (5) to reach deeply nested pages.
	if _, err := c.raw.Spider().SetOptionMaxDepth(10); err != nil {
		c.logger.Warn().Err(err).Msg("Could not set spider max depth")
	}

	resp, err := c.raw.Spider().Scan(target, "", "", "", "")
	if err != nil {
		return "", err
	}
	id, ok := resp["scan"].(string)
	if !ok {
		return "", fmt.Errorf("unexpected response from scanner: missing scan id")
	}
	return id, nil
}

func (c *Client) SpiderStatus(ctx context.Context, scanID string) (int, error) {
	resp, err := c.raw.Spider().Status(scanID)
	if err != nil {
		return 0, err
	}
	return parseIntField(resp, "status")
}

func (c *Client) StartPassiveScan(ctx context.Context) error {
	_, err := c.raw.Pscan().EnableAllScanners()
	return err
}

func (c *Client) PassiveScanQueueSize(ctx context.Context) (int, error) {
	resp, err := c.raw.Pscan().RecordsToScan()
	if err != nil {
		return 0, err
	}
	return parseIntField(resp, "recordsToScan")
}

func (c *Client) StartActiveScan(ctx context.Context, target string) (string, error) {
	resp, err := c.raw.Ascan().Scan(target, "", "", "", "", "", "")
	if err != nil {
		return "", err
	}
	id, ok := resp["scan"].(string)
	if !ok {
		return "", fmt.Errorf("unexpected response from scanner: missing scan id")
	}
	return id, nil
}

func (c *Client) ActiveScanStatus(ctx context.Context, scanID string) (int, error) {
	resp, err := c.raw.Ascan().Status(scanID)
	if err != nil {
		return 0, err
	}
	return parseIntField(resp, "status")
}

func (c *Client) StopActiveScan(ctx context.Context, scanID string) error {
	_, err := c.raw.Ascan().Stop(scanID)
	return err
}

func (c *Client) StartOpenAPIScan(ctx context.Context, specURL, target string) error {
	_, err := c.raw.Openapi().ImportUrl(specURL, target, "")
	if err != nil {
		return fmt.Errorf("failed to import API specification: %w", err)
	}
	return nil
}

func (c *Client) GenerateJSONReport(ctx context.Context) ([]byte, error) {
	url := fmt.Sprintf("http://127.0.0.1:%d/OTHER/core/other/jsonreport/?apikey=%s",
		c.cfg.Port, c.cfg.APIKey)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build report request: %w", err)
	}

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve scan report: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("scanner returned unexpected status %d when generating report", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read scan report: %w", err)
	}
	return data, nil
}

func (c *Client) ListAuthRules(ctx context.Context) []string {
	reqURL := fmt.Sprintf("http://127.0.0.1:%d/JSON/replacer/view/rules/?apikey=%s",
		c.cfg.Port, c.cfg.APIKey)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		c.logger.Warn().Err(err).Msg("Auth verification: could not build request")
		return nil
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		c.logger.Warn().Err(err).Msg("Auth verification: request failed")
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		c.logger.Warn().Int("status", resp.StatusCode).Str("body", string(body)).
			Msg("Auth verification: replacer API returned unexpected status")
		return nil
	}

	var result struct {
		Rules []struct {
			Description string `json:"description"`
			Enabled     string `json:"enabled"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		c.logger.Warn().Err(err).Str("body", string(body)).Msg("Auth verification: could not parse replacer rules")
		return nil
	}

	var active []string
	for _, r := range result.Rules {
		if r.Enabled == "true" && strings.HasPrefix(r.Description, "auth-") {
			active = append(active, strings.TrimPrefix(r.Description, "auth-"))
		}
	}
	c.logger.Debug().Int("total_rules", len(result.Rules)).Int("auth_rules", len(active)).Msg("Auth verification: replacer rules checked")
	return active
}

// DiscoveredURLs returns all URLs in ZAP's sites tree for the given base URL.
// This covers every URL the spider visited, not just those with findings.
func (c *Client) DiscoveredURLs(ctx context.Context, baseURL string) ([]string, error) {
	reqURL := fmt.Sprintf("http://127.0.0.1:%d/JSON/core/view/urls/?apikey=%s&baseurl=%s",
		c.cfg.Port, c.cfg.APIKey, baseURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}

	httpClient := &http.Client{Timeout: 30 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result struct {
		URLs []string `json:"urls"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result.URLs, nil
}

func (c *Client) Shutdown(ctx context.Context) error {
	_, err := c.raw.Core().Shutdown()
	return err
}

func parseIntField(resp map[string]interface{}, field string) (int, error) {
	v, ok := resp[field]
	if !ok {
		return 0, fmt.Errorf("missing field %q in scanner response", field)
	}
	switch val := v.(type) {
	case string:
		var n int
		if _, err := fmt.Sscanf(val, "%d", &n); err != nil {
			return 0, fmt.Errorf("cannot parse field %q as integer: %v", field, val)
		}
		return n, nil
	case json.Number:
		n, err := val.Int64()
		return int(n), err
	case float64:
		return int(val), nil
	default:
		return 0, fmt.Errorf("unexpected type for field %q", field)
	}
}
