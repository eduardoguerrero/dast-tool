package assets

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed engine/zap-2.17.0.jar engine/lib engine/plugin
var engineFS embed.FS

func ExtractEngine() (jarPath string, cleanup func(), err error) {
	tempDir, err := os.MkdirTemp("", "zap-engine-*")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create engine temp dir: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(tempDir) }

	jarData, err := engineFS.ReadFile("engine/zap-2.17.0.jar")
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to read embedded engine: %w", err)
	}
	jarPath = filepath.Join(tempDir, "zap-2.17.0.jar")
	if err = os.WriteFile(jarPath, jarData, 0o600); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to extract engine jar: %w", err)
	}

	for _, dir := range []string{"lib", "plugin"} {
		if err = extractDir(engineFS, "engine/"+dir, filepath.Join(tempDir, dir)); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("failed to extract engine %s: %w", dir, err)
		}
	}

	return jarPath, cleanup, nil
}

func extractDir(fsys embed.FS, srcRoot, destRoot string) error {
	return fs.WalkDir(fsys, srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(path, srcRoot)
		dest := filepath.Join(destRoot, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(dest, 0o755)
		}
		data, err := fsys.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dest, data, 0o600)
	})
}
