package main

import (
	"testing"

	"github.com/docopt/docopt-go"
)

func TestUsageParses(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler}
	opts, err := parser.ParseArgs(usage, []string{"lint", "--root=/x", "--strict"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if cmd, _ := opts.String("<command>"); cmd != "lint" {
		t.Errorf("command = %q", cmd)
	}
	if root, _ := opts.String("--root"); root != "/x" {
		t.Errorf("root = %q", root)
	}
}
