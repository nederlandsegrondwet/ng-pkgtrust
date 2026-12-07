package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestScan(t *testing.T) {
	dir := project(t, map[string]string{
		"package.json":     `{"dependencies": {"express": "^4.0.0", "local": "file:../x"}}`,
		"requirements.txt": "requests==2.31.0\n",
	})
	tests := []struct {
		name     string
		args     []string
		code     int
		contains []string
	}{
		{"directory", []string{"scan", dir}, ExitOK, []string{"express", "requests", "2 packages: 2 low"}},
		{"single file", []string{"scan", filepath.Join(dir, "requirements.txt")}, ExitOK, []string{"requests 2.31.0"}},
		{"missing path", []string{"scan", filepath.Join(dir, "nope")}, ExitError, nil},
		{"unsupported file", []string{"scan", filepath.Join(dir, "package.json") + ".bak"}, ExitError, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := execute(t, nil, tt.args...)
			if r.code != tt.code {
				t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", r.code, tt.code, r.stdout, r.stderr)
			}
			for _, s := range tt.contains {
				if !strings.Contains(r.stdout, s) {
					t.Errorf("stdout does not contain %q:\n%s", s, r.stdout)
				}
			}
		})
	}
}

func TestScanFailUnder(t *testing.T) {
	dir := project(t, map[string]string{"package.json": `{"dependencies": {"express": "1.0.0", "expresss": "*"}}`})
	r := execute(t, nil, "scan", dir, "--fail-under", "60")
	if r.code != ExitBelowThreshold || !strings.Contains(r.stderr, "below --fail-under 60") {
		t.Errorf("exit = %d, stderr = %q", r.code, r.stderr)
	}
}

func TestScanUnknownPackageIsAnError(t *testing.T) {
	dir := project(t, map[string]string{"requirements.txt": "requests\nreqeusts\n"})
	r := execute(t, nil, "scan", dir)
	if r.code != ExitError || !strings.Contains(r.stdout, "did you mean") {
		t.Errorf("exit = %d\nstdout: %s", r.code, r.stdout)
	}
}

func TestScanEmptyProject(t *testing.T) {
	dir := project(t, map[string]string{"package.json": `{"dependencies": {"local": "file:../x"}}`})
	r := execute(t, nil, "scan", dir)
	if r.code != ExitOK || !strings.Contains(r.stderr, "no registry dependencies") {
		t.Errorf("exit = %d, stderr = %q", r.code, r.stderr)
	}
}
