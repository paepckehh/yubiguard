package main

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"paepcke.de/yubiguard/internal/version"
)

// go run paepcke.de/yubiguard/cmd/yubiguard@version builds what a module proxy
// serves and nothing else: no vendor directory, no Makefile step, no replace
// directive. This test serves the working tree from a local file proxy the same
// way, so a build that only works after `make` fails here with the same error.
func TestGoRunAtVersion(t *testing.T) {
	t.Parallel()
	const tag = "v0.0.0-local"

	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..")
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	cache, err := output(goTool, "env", "GOMODCACHE")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The module cache is written read-only, so make it removable before the temp dir goes.
	t.Cleanup(func() { writable(filepath.Join(dir, "cache")) })
	proxy := filepath.Join(dir, "proxy")
	if err := publish(root, proxy, tag); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run := exec.CommandContext(ctx, goTool, "run", "paepcke.de/yubiguard/cmd/yubiguard@"+tag, "version")
	// A fresh module cache takes the dependencies from the cache of this machine.
	run.Env = append(os.Environ(),
		"GOFLAGS=",
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"GOSUMDB=off",
		"GOMODCACHE="+filepath.Join(dir, "cache"),
		"GOPROXY=file://"+proxy+",file://"+filepath.Join(cache, "cache", "download"),
	)
	// Downloads go to stderr, the program prints the version to stdout.
	var errs bytes.Buffer
	run.Stderr = &errs
	out, err := run.Output()
	if err != nil {
		t.Fatalf("go run paepcke.de/yubiguard/cmd/yubiguard@%s: %v\n%s", tag, err, errs.Bytes())
	}
	// Nothing passes -ldflags here, so the program prints its built-in release tag.
	if got := string(out); got != "yubiguard "+version.Version+"\n" {
		t.Errorf("output = %q, want %q", got, "yubiguard "+version.Version+"\n")
	}
}

func output(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(out)), err
}

// writable makes everything below path writable so that it can be deleted.
func writable(path string) {
	filepath.WalkDir(path, func(name string, entry fs.DirEntry, _ error) error {
		os.Chmod(name, 0o755)
		return nil
	})
}

// publish writes the Go sources of the module as the zip, info and mod files a
// file proxy serves for one version.
func publish(root, proxy, version string) error {
	target := filepath.Join(proxy, "paepcke.de", "yubiguard", "@v")
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	zipFile, err := os.Create(filepath.Join(target, version+".zip"))
	if err != nil {
		return err
	}
	defer zipFile.Close()
	zw := zip.NewWriter(zipFile)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		// Only the sources travel: no build artifacts and nothing that starts with a dot.
		if entry.IsDir() {
			if name != "." && (strings.HasPrefix(name, ".") || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !slices.Contains([]string{".go", ".mod", ".sum"}, filepath.Ext(name)) {
			return nil
		}
		source, err := os.Open(path)
		if err != nil {
			return err
		}
		defer source.Close()
		writer, err := zw.CreateHeader(&zip.FileHeader{Name: "paepcke.de/yubiguard@" + version + "/" + name, Method: zip.Deflate})
		if err != nil {
			return err
		}
		_, err = io.Copy(writer, source)
		return err
	})
	if err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return err
	}
	for name, body := range map[string][]byte{
		version + ".info": []byte(`{"Version":"` + version + `","Time":"2026-12-15T00:00:00Z"}`),
		version + ".mod":  goMod,
		"list":            []byte(version + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(target, name), body, 0o644); err != nil {
			return err
		}
	}
	return zipFile.Close()
}
