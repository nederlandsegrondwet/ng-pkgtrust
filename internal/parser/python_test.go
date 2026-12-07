package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestRequirements(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"requirements.txt": `# comment
requests==2.31.0
Django>=4.2,<5  # web framework
numpy
flask[async]==3.0.0 ; python_version >= "3.8"
urllib3 === 2.0.7
pandas==2.*
--index-url https://example.com/simple
-e git+https://github.com/a/b.git#egg=b
./local/package
pip @ https://example.com/pip.whl
hashed==1.0.0 \
    --hash=sha256:abc
-r dev/requirements-dev.txt
-c constraints.txt
`,
		"dev/requirements-dev.txt": "pytest==8.0.0\n--requirement=../requirements.txt\nrequests==2.31.0\n",
	})
	deps, err := Requirements(openRoot(t, dir), "requirements.txt", "requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, deps, "requests@2.31.0", "Django", "numpy", "flask@3.0.0", "urllib3@2.0.7", "pandas", "hashed@1.0.0", "pytest@8.0.0")
	last := deps[len(deps)-1]
	if last.File != "dev/requirements-dev.txt" || last.Line != 1 {
		t.Errorf("pytest location = %s:%d", last.File, last.Line)
	}
	if deps[6].Line != 12 {
		t.Errorf("continued line reported at %d, want 12", deps[6].Line)
	}
}

func TestRequirementsBlocksTraversal(t *testing.T) {
	outside := writeFiles(t, map[string]string{"secret.txt": "stolen==1.0\n"})
	for _, include := range []string{
		"-r ../secret.txt",
		"-r " + filepath.ToSlash(filepath.Join(outside, "secret.txt")),
		"-r link/secret.txt",
	} {
		dir := writeFiles(t, map[string]string{"requirements.txt": include + "\n"})
		_ = os.Symlink(outside, filepath.Join(dir, "link"))
		_, err := Requirements(openRoot(t, dir), "requirements.txt", "requirements.txt")
		if err == nil {
			t.Errorf("%q: expected error, include escaped the root", include)
		}
	}
}

func TestRequirementsIncludeCycle(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"requirements.txt": "-r b.txt\na==1.0\n",
		"b.txt":            "-r requirements.txt\nb==1.0\n",
	})
	deps, err := Requirements(openRoot(t, dir), "requirements.txt", "requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, deps, "b@1.0", "a@1.0")
}

func TestDiscover(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"package.json":         "{}",
		"package-lock.json":    "{}",
		"requirements.txt":     "",
		"requirements-dev.txt": "",
		"README.md":            "",
		"sub/requirements.txt": "",
	})
	got, files, err := Discover(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != dir || strings.Join(files, ",") != "package-lock.json,requirements-dev.txt,requirements.txt" {
		t.Errorf("Discover = %q, %v", got, files)
	}

	_, files, err = Discover(filepath.Join(dir, "package.json"))
	if err != nil || len(files) != 1 || files[0] != "package.json" {
		t.Errorf("Discover(file) = %v, %v", files, err)
	}
	if _, _, err := Discover(filepath.Join(dir, "README.md")); err == nil {
		t.Error("expected error for unsupported file")
	}
	if _, _, err := Discover(filepath.Join(dir, "missing")); err == nil {
		t.Error("expected error for missing path")
	}
	if _, _, err := Discover(writeFiles(t, map[string]string{"x.txt": ""})); err == nil {
		t.Error("expected error for directory without dependency files")
	}
}

func TestParseRequirement(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"requests", "requests", true},
		{"requests==2.31.0", "requests@2.31.0", true},
		{"requests == 2.31.0", "requests@2.31.0", true},
		{"requests~=2.31", "requests", true},
		{"requests[socks]==2.31.0", "requests@2.31.0", true},
		{"requests==2.31.0; sys_platform == 'win32'", "requests@2.31.0", true},
		{"requests==2.31.0 --hash=sha256:x", "requests@2.31.0", true},
		{"pkg @ file:///tmp/x", "", false},
		{"https://example.com/x.whl", "", false},
		{"!!!", "", false},
	}
	for _, tt := range tests {
		ref, ok := parseRequirement(tt.in)
		if ok != tt.ok || (ok && ref.String() != tt.want) {
			t.Errorf("parseRequirement(%q) = %v, %v; want %q, %v", tt.in, ref, ok, tt.want, tt.ok)
		}
	}
}
