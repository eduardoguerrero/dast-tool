package scan

import (
	"fmt"
	"time"

	"github.com/rs/zerolog"
)

type ScanMode string

const (
	BaselineScan   ScanMode = "baseline"
	FullActiveScan ScanMode = "full"
	APIScan        ScanMode = "api"
)

type AuthConfig struct {
	BearerToken string
	Headers     []string
	Cookies     []string
}

type Config struct {
	TargetURL    string
	OpenAPISpec  string
	Mode         ScanMode
	Timeout      time.Duration
	PollInterval time.Duration
	ZAPJarPath   string
	LogDir       string
	Auth         AuthConfig
	Logger       zerolog.Logger
}

func (c Config) Validate() error {
	if c.TargetURL == "" {
		return fmt.Errorf("target URL must not be empty")
	}
	if c.Mode == APIScan && c.OpenAPISpec == "" {
		return fmt.Errorf("OpenAPI spec is required for api scan mode")
	}
	if c.ZAPJarPath == "" {
		return fmt.Errorf("engine jar path must not be empty")
	}
	return nil
}
