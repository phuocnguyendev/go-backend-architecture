// Package test holds suite-level checks that span the whole repository.
package test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/phuocnguyendev/go-backend-architecture"

// TestDependencyRule enforces the Clean Architecture dependency direction at
// build time.
//
// This test is the reason the architecture survives contact with a growing
// team. A layering rule that lives only in a README is a rule that is broken
// within a quarter: someone imports gorm into a domain package to "just add a
// tag", review misses it, and six months later the domain cannot be tested
// without a database. Here, that import fails CI with a message naming the
// file.
func TestDependencyRule(t *testing.T) {
	root := repoRoot(t)

	type rule struct {
		// dir is matched against the package's path relative to the repo root,
		// using '/' separators.
		match func(pkgDir string) bool
		// forbidden import prefixes.
		forbidden []string
		reason    string
	}

	rules := []rule{
		{
			match: func(p string) bool {
				return strings.HasPrefix(p, "internal/modules/") &&
					containsSegment(p, "domain")
			},
			forbidden: []string{
				"github.com/gin-gonic/gin",
				"gorm.io/",
				"github.com/redis/",
				"github.com/golang-jwt/",
				"github.com/rabbitmq/",
				modulePath + "/internal/platform/",
			},
			reason: "the domain layer must not depend on frameworks, databases or platform code; " +
				"it may import only the standard library and internal/shared/kernel",
		},
		{
			match: func(p string) bool {
				return strings.HasPrefix(p, "internal/modules/") &&
					containsSegment(p, "application")
			},
			forbidden: []string{
				"github.com/gin-gonic/gin",
				"gorm.io/",
				"github.com/redis/",
				modulePath + "/internal/platform/database",
				modulePath + "/internal/platform/cache",
				modulePath + "/internal/platform/httpx",
			},
			reason: "the application layer orchestrates use cases through ports; it must not know " +
				"about HTTP or about a concrete database or cache",
		},
		{
			match: func(p string) bool {
				return strings.HasPrefix(p, "internal/modules/") &&
					containsSegment(p, "presentation")
			},
			forbidden: []string{
				"gorm.io/",
				modulePath + "/internal/platform/database",
			},
			reason: "the presentation layer talks to the application layer, never straight to persistence",
		},
		{
			match: func(p string) bool {
				return strings.HasPrefix(p, "internal/shared/kernel")
			},
			forbidden: []string{
				"github.com/gin-gonic/gin",
				"gorm.io/",
				"github.com/redis/",
				modulePath + "/internal/platform/",
				modulePath + "/internal/modules/",
			},
			reason: "shared/kernel holds pure domain primitives and must stay dependency-free",
		},
		{
			match: func(p string) bool {
				return strings.HasPrefix(p, "internal/platform/")
			},
			forbidden: []string{
				modulePath + "/internal/modules/",
			},
			reason: "platform is generic technical infrastructure and must not depend on a business module",
		},
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "bin" || d.Name() == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		pkgDir := filepath.ToSlash(filepath.Dir(rel))

		imports := importsOf(t, path)

		for _, r := range rules {
			if !r.match(pkgDir) {
				continue
			}
			for _, imp := range imports {
				for _, bad := range r.forbidden {
					if strings.HasPrefix(imp, bad) {
						t.Errorf("%s imports %q\n  rule: %s", relSlash, imp, r.reason)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}

// TestModulesDoNotReachIntoEachOther enforces the bounded-context boundary.
//
// Modules integrate through a module's contract package or through domain
// events, never by importing another module's domain, application or
// infrastructure. Without this check, a modular monolith decays into a
// distributed ball of mud that cannot be split later.
func TestModulesDoNotReachIntoEachOther(t *testing.T) {
	root := repoRoot(t)
	modulesRoot := filepath.Join(root, "internal", "modules")

	if _, err := os.Stat(modulesRoot); os.IsNotExist(err) {
		t.Skip("no modules yet")
	}

	err := filepath.WalkDir(modulesRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		relSlash := filepath.ToSlash(rel)

		// internal/modules/<name>/...
		parts := strings.Split(relSlash, "/")
		if len(parts) < 3 {
			return nil
		}
		owner := parts[2]

		for _, imp := range importsOf(t, path) {
			prefix := modulePath + "/internal/modules/"
			if !strings.HasPrefix(imp, prefix) {
				continue
			}
			rest := strings.TrimPrefix(imp, prefix)
			other := strings.SplitN(rest, "/", 2)[0]
			if other == owner {
				continue
			}
			if !strings.Contains(rest, "/contract") {
				t.Errorf("%s imports %q\n  rule: module %q may only reach module %q through its contract package",
					relSlash, imp, owner, other)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk modules: %v", err)
	}
}

func importsOf(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := make([]string, 0, len(f.Imports))
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

func containsSegment(p, segment string) bool {
	for _, s := range strings.Split(p, "/") {
		if s == segment {
			return true
		}
	}
	return false
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// The test lives in <root>/test.
	return filepath.Dir(wd)
}
