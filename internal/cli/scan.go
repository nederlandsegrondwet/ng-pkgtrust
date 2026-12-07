package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/parser"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func newScanCmd(env Env, o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "scan [path]",
		Short: "Score every dependency in a project",
		Long: `Scan reads package-lock.json (or package.json when there is no lockfile)
and requirements*.txt files, then scores every dependency it finds.
Pass a directory to scan all of them, or a single dependency file.`,
		Example: `  pkgtrust scan
  pkgtrust scan ./package.json
  pkgtrust scan ./requirements.txt --format json
  pkgtrust scan . --fail-under 60 --format sarif > pkgtrust.sarif`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			deps, err := readDependencies(target)
			if err != nil {
				return err
			}
			if len(deps) == 0 {
				fmt.Fprintln(env.Stderr, "pkgtrust: no registry dependencies found")
				return nil
			}
			return o.run(cmd.Context(), env, deps)
		},
	}
}

func readDependencies(target string) ([]pkg.Dependency, error) {
	dir, files, err := parser.Discover(filepath.Clean(target))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()

	var deps []pkg.Dependency
	for _, name := range files {
		display := displayPath(filepath.Join(dir, name))
		found, err := parser.Parse(root, name, display)
		if err != nil {
			return nil, err
		}
		deps = append(deps, found...)
	}
	return parser.Dedupe(deps), nil
}

// displayPath makes path relative to the working directory when it lies
// inside it, so SARIF locations match the repository layout.
func displayPath(path string) string {
	if wd, err := os.Getwd(); err == nil {
		if abs, err := filepath.Abs(path); err == nil {
			if rel, err := filepath.Rel(wd, abs); err == nil && filepath.IsLocal(rel) {
				path = rel
			}
		}
	}
	return filepath.ToSlash(path)
}
