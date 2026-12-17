package main

import (
	"os"
	"testing"
)

func TestMainVersion(t *testing.T) {
	old := os.Args
	defer func() { exit = os.Exit; os.Args = old }()
	os.Args = []string{"ignoreproof", "-V"}
	code := -1
	exit = func(n int) { code = n }
	main()
	if code != 0 {
		t.Fatal(code)
	}
}
