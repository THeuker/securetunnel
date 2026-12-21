package controlplane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The console's build is committed. Its SOURCE_HASH must match the sources
// in web/, so a change there without "npm run build" fails here.
func TestConsoleBuildIsCurrent(t *testing.T) {
	const root = "../../web"
	if _, err := os.Stat(root); err != nil {
		t.Skip("no web/ sources here")
	}
	built, err := webFiles.ReadFile("web/SOURCE_HASH")
	if err != nil {
		t.Fatal("the console has not been built: cd web; npm ci; npm run build")
	}
	got, err := sourceHash(root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(built)) != got {
		t.Fatal("the console build is older than its sources in web/: cd web; npm run build, and commit internal/controlplane/web")
	}
}

// sourceHash matches sourceHash in web/vite.config.ts: SHA-256 over each
// file's slash path and content with CRLF turned into LF, sorted by path.
func sourceHash(root string) (string, error) {
	var files []string
	for _, p := range []string{"index.html", "package.json", "package-lock.json", "vite.config.ts", "tsconfig.json", "src"} {
		err := filepath.WalkDir(filepath.Join(root, p), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(root, path)
			files = append(files, filepath.ToSlash(rel))
			return err
		})
		if err != nil {
			return "", err
		}
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return "", err
		}
		h.Write([]byte(rel + "\n"))
		h.Write(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
