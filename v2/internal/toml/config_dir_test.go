package toml

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Loading a directory of configuration files used to print the merged result,
// password hashes and OTP secrets included, to standard output.
func TestConfigDirectoryIsNotPrinted(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "users.cfg"), []byte(`
[[users]]
  name = "alice"
  otpsecret = "secret-marker"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	cfg, err := parseConfigFile(dir, nil)
	os.Stdout = stdout
	w.Close()
	if err != nil {
		t.Fatal(err)
	}

	printed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(printed), "secret-marker") {
		t.Errorf("loading a configuration directory printed its secrets:\n%s", printed)
	}
	if len(cfg.Users) != 1 || cfg.Users[0].OTPSecret != "secret-marker" {
		t.Errorf("users = %+v, want alice and the secret", cfg.Users)
	}
}
