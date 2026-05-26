package engine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

type Config struct {
	ZAPJarPath    string
	TempDir       string
	LogDir        string
	ReplacerRules []ReplacerRule
	Logger        zerolog.Logger
}

type Manager struct {
	cfg      Config
	startup  StartupConfig
	cmd      *exec.Cmd
	logFile  *os.File
	tempDir  string
	logPath  string
	logger   zerolog.Logger
	stopOnce sync.Once
	exitCh   chan struct{}
	exitErr  error
}

func NewManager(cfg Config) (*Manager, error) {
	if cfg.ZAPJarPath == "" {
		return nil, fmt.Errorf("engine jar path must not be empty")
	}
	if _, err := os.Stat(cfg.ZAPJarPath); err != nil {
		return nil, fmt.Errorf("engine jar not found at %s", cfg.ZAPJarPath)
	}
	return &Manager{cfg: cfg, logger: cfg.Logger}, nil
}

func (m *Manager) Start(ctx context.Context) error {
	key, err := GenerateAPIKey()
	if err != nil {
		return err
	}
	port, err := FindFreePort()
	if err != nil {
		return err
	}

	tempDir := m.cfg.TempDir
	if tempDir == "" {
		tempDir, err = os.MkdirTemp("", "zap-engine-*")
		if err != nil {
			return fmt.Errorf("failed to create temp directory: %w", err)
		}
	}
	m.tempDir = tempDir

	var logPath string
	if m.cfg.LogDir != "" {
		if err := os.MkdirAll(m.cfg.LogDir, 0o755); err != nil {
			return fmt.Errorf("failed to create log directory: %w", err)
		}
		ts := time.Now().Format("20060102-150405")
		logPath = filepath.Join(m.cfg.LogDir, fmt.Sprintf("engine-%s.log", ts))
	} else {
		logPath = filepath.Join(tempDir, "engine.log")
	}
	m.logPath = logPath

	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("failed to create engine log file: %w", err)
	}
	m.logFile = lf

	m.startup = StartupConfig{Port: port, APIKey: key, TempDir: tempDir}
	args := BuildStartupArgs(port, key, m.cfg.ZAPJarPath, tempDir, m.cfg.ReplacerRules)

	javaBin, err := detectJavaPath()
	if err != nil {
		return err
	}
	m.cmd = exec.CommandContext(ctx, javaBin, args...)
	m.cmd.Stdout = lf
	m.cmd.Stderr = lf

	m.logger.Debug().Str("java", javaBin).Int("port", port).Msg("Starting scanner engine")

	if err := m.cmd.Start(); err != nil {
		if closeErr := lf.Close(); closeErr != nil {
			m.logger.Warn().Err(closeErr).Msg("Failed to close engine log file after start failure")
		}
		return fmt.Errorf("failed to start scanner engine: %w", err)
	}

	m.exitCh = make(chan struct{})
	go func() {
		m.exitErr = m.cmd.Wait()
		close(m.exitCh)
	}()

	return nil
}

func (m *Manager) Stop(ctx context.Context) error {
	var stopErr error
	m.stopOnce.Do(func() {
		stopErr = m.doStop(ctx)
	})
	return stopErr
}

func (m *Manager) doStop(ctx context.Context) error {
	if m.cmd == nil || m.cmd.Process == nil {
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	select {
	case <-shutdownCtx.Done():
		m.logger.Warn().Msg("Engine did not exit gracefully — killing process")
		_ = m.cmd.Process.Kill()
		<-m.exitCh
	case <-m.exitCh:
		if m.exitErr != nil {
			m.logger.Warn().Err(m.exitErr).Str("log", m.TempLogPath()).
				Msg("Engine exited with error")
		}
	}

	if err := m.closeLog(); err != nil {
		m.logger.Warn().Err(err).Msg("Failed to close engine log file")
	}
	if m.tempDir != "" {
		if err := os.RemoveAll(m.tempDir); err != nil {
			m.logger.Warn().Err(err).Str("dir", m.tempDir).Msg("Failed to remove engine temp directory")
		}
	}
	return nil
}

func (m *Manager) Done() <-chan struct{} { return m.exitCh }

func (m *Manager) APIKey() string { return m.startup.APIKey }

func (m *Manager) APIPort() int { return m.startup.Port }

func (m *Manager) TempLogPath() string {
	return m.logPath
}

func (m *Manager) closeLog() error {
	if m.logFile != nil {
		err := m.logFile.Close()
		m.logFile = nil
		return err
	}
	return nil
}

func detectJavaPath() (string, error) {
	bin := "java"
	if runtime.GOOS == "windows" {
		bin = "java.exe"
	}
	isJDKDir := func(dir string) bool {
		_, err := os.Stat(filepath.Join(dir, "bin", bin))
		return err == nil
	}

	if exe, err := os.Executable(); err == nil {
		if candidate := filepath.Join(filepath.Dir(exe), "jdk"); isJDKDir(candidate) {
			return filepath.Join(candidate, "bin", bin), nil
		}
	}
	for _, env := range []string{"JAVA_HOME", "JDK_HOME"} {
		if v := os.Getenv(env); v != "" && isJDKDir(v) {
			return filepath.Join(v, "bin", bin), nil
		}
	}
	if java, err := exec.LookPath(bin); err == nil {
		return java, nil
	}
	return "", fmt.Errorf("JDK not found: install a JDK and set JAVA_HOME or JDK_HOME")
}
