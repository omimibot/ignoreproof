package main

import (
	"os"

	"github.com/omimibot/ignoreproof/internal/cli"
)

var exit = os.Exit

func main() { exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) }
