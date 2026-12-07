// Command pkgtrust checks how trustworthy a package is before you install it.
package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Execute(ctx, cli.Env{
		Version: version,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Getenv:  os.Getenv,
		Now:     time.Now,
	}, os.Args[1:])
	stop()
	os.Exit(code)
}
