package pkg

import "testing"

func TestValidateName(t *testing.T) {
	tests := []struct {
		eco  Ecosystem
		name string
		ok   bool
	}{
		{NPM, "express", true},
		{NPM, "@types/node", true},
		{NPM, "JSONStream", true},
		{NPM, "lodash.merge", true},
		{NPM, "../etc/passwd", false},
		{NPM, "a/b", false},
		{NPM, ".hidden", false},
		{NPM, "has space", false},
		{NPM, "", false},
		{PyPI, "requests", true},
		{PyPI, "Django", true},
		{PyPI, "zope.interface", true},
		{PyPI, "python_dateutil", true},
		{PyPI, "-bad", false},
		{PyPI, "bad/../x", false},
		{PyPI, "x\x1b[31m", false},
	}
	for _, tt := range tests {
		err := ValidateName(tt.eco, tt.name)
		if (err == nil) != tt.ok {
			t.Errorf("ValidateName(%s, %q) err = %v, want ok=%v", tt.eco, tt.name, err, tt.ok)
		}
	}
}

func TestParseRef(t *testing.T) {
	tests := []struct {
		eco     Ecosystem
		in      string
		name    string
		version string
		wantErr bool
	}{
		{NPM, "express", "express", "", false},
		{NPM, "express@4.18.2", "express", "4.18.2", false},
		{NPM, "@types/node", "@types/node", "", false},
		{NPM, "@types/node@20.1.0", "@types/node", "20.1.0", false},
		{PyPI, "requests==2.31.0", "requests", "2.31.0", false},
		{PyPI, "requests@2.31.0", "requests", "2.31.0", false},
		{NPM, "express@../../x", "", "", true},
	}
	for _, tt := range tests {
		ref, err := ParseRef(tt.eco, tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ParseRef(%q) err = %v", tt.in, err)
		}
		if err == nil && (ref.Name != tt.name || ref.Version != tt.version) {
			t.Errorf("ParseRef(%q) = %+v", tt.in, ref)
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize(PyPI, "Python_Dateutil"); got != "python-dateutil" {
		t.Errorf("got %q", got)
	}
	if got := Normalize(PyPI, "zope..Interface"); got != "zope-interface" {
		t.Errorf("got %q", got)
	}
	if got := Normalize(NPM, "JSONStream"); got != "jsonstream" {
		t.Errorf("got %q", got)
	}
}

func TestParseRepo(t *testing.T) {
	tests := []struct {
		in   string
		want Repo
		ok   bool
	}{
		{"git+https://github.com/expressjs/express.git", Repo{"github.com", "expressjs", "express"}, true},
		{"https://github.com/DefinitelyTyped/DefinitelyTyped.git", Repo{"github.com", "DefinitelyTyped", "DefinitelyTyped"}, true},
		{"git://github.com/a/b.git", Repo{"github.com", "a", "b"}, true},
		{"git+ssh://git@github.com/a/b.git", Repo{"github.com", "a", "b"}, true},
		{"git@github.com:a/b.git", Repo{"github.com", "a", "b"}, true},
		{"github:a/b", Repo{"github.com", "a", "b"}, true},
		{"gitlab:a/b", Repo{"gitlab.com", "a", "b"}, true},
		{"a/b", Repo{"github.com", "a", "b"}, true},
		{"https://github.com/psf/requests/tree/main", Repo{"github.com", "psf", "requests"}, true},
		{"", Repo{}, false},
		{"not a url", Repo{}, false},
		{"https://github.com/", Repo{}, false},
		{"file:///etc/passwd", Repo{}, false},
		{"javascript:alert(1)", Repo{}, false},
	}
	for _, tt := range tests {
		got, ok := ParseRepo(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("ParseRepo(%q) = %+v, %v; want %+v, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}
