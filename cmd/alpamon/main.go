package main

import (
	"os"

	"github.com/alpacax/alpamon/v2/cmd/alpamon/command"
	"github.com/alpacax/alpamon/v2/internal/fileinstall"
)

func main() {
	// This needs only its arguments, so it comes before any
	// agent setup.
	if len(os.Args) > 1 && os.Args[1] == fileinstall.Subcommand {
		os.Exit(fileinstall.Main(os.Args[2:], os.Stderr))
	}
	if err := command.RootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
