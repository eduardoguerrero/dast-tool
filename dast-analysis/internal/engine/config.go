package engine

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

type StartupConfig struct {
	Port    int
	APIKey  string
	TempDir string
}

type ReplacerRule struct {
	Description string
	MatchString string
	Replacement string
}

func GenerateAPIKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate API key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func FindFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("failed to find free port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func BuildStartupArgs(port int, apiKey, jarPath, tempDir string, rules []ReplacerRule) []string {
	jvmArgs := []string{
		"-Dprogram.name=zap-engine",
		"-Djava.awt.headless=true",
	}

	libDir := filepath.Join(filepath.Dir(jarPath), "lib")
	if info, err := os.Stat(libDir); err == nil && info.IsDir() {
		glob := filepath.Join(libDir, "*")
		sep := string(os.PathListSeparator)
		cp := jarPath + sep + glob
		jvmArgs = append(jvmArgs, "-cp", cp, "org.zaproxy.zap.ZAP")
	} else {
		jvmArgs = append(jvmArgs, "-jar", jarPath)
	}

	args := append(jvmArgs,
		"-daemon",
		"-host", "127.0.0.1",
		"-port", fmt.Sprintf("%d", port),
		"-dir", tempDir,
		"-config", fmt.Sprintf("api.key=%s", apiKey),
		"-config", "api.addrs.addr.name=127\\.0\\.0\\.1|zap",
		"-config", "api.addrs.addr.regex=true",
		"-config", "stats.enabled=false",
	)

	for i, r := range rules {
		prefix := fmt.Sprintf("replacer.full_list(%d)", i)
		args = append(args,
			"-config", fmt.Sprintf("%s.description=%s", prefix, r.Description),
			"-config", fmt.Sprintf("%s.enabled=true", prefix),
			"-config", fmt.Sprintf("%s.matchtype=REQ_HEADER", prefix),
			"-config", fmt.Sprintf("%s.matchstr=%s", prefix, r.MatchString),
			"-config", fmt.Sprintf("%s.regex=false", prefix),
			"-config", fmt.Sprintf("%s.replacement=%s", prefix, r.Replacement),
		)
	}
	return args
}
