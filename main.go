package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	docopt "github.com/docopt/docopt-go"

	"sshd-config/internal/lint"
	"sshd-config/internal/lsp"
	"sshd-config/internal/sshdconfig"
)

var (
	// Version for sshd-config
	Version string
	elogger = log.New(os.Stderr, "", 0)
	logger  = log.New(os.Stdout, "", 0)
)

// osRelease is read to detect the distro when --distro is not given.
const osRelease = "/etc/os-release"

var usage = `sshd-config.

Usage: sshd-config <command> [<key>] [<value>] [--filename=<filename>] [--distro=<distro>] [--root=<dir>] [--strict] [--stdio]
       sshd-config -h | --help
       sshd-config -v | --version

Options:
  -h --help              Show this screen.
  -v --version           Show version.
  --filename=<filename>  The sshd-config to modify [default: /etc/ssh/sshd_config]
  --distro=<distro>      Release to lint against: ` + strings.Join(lint.DistroIDs(), ", ") + `.
                         Detected from /etc/os-release when not given.
  --root=<dir>           Directory that absolute Include paths are resolved
                         under, for linting a config tree from another host.
                         A broken include symlink is then a warning, which
                         fails lint only with --strict.
  --strict               Make lint exit non-zero on warnings too.
  --stdio                Accepted and ignored by lsp, which always uses stdio.

Commands:
   add        Add a value to a key
   get        Get a key's values
   help       Print this help output
   lint       Lint a config against the distro's sshd and best practices
   lsp        Run a language server on stdin and stdout
   set        Set a value on a key
   unset      Unset all instances of a key`

func main() {
	arguments, _ := docopt.ParseArgs(usage, os.Args[1:], Version)
	os.Exit(run(arguments))
}

func run(arguments docopt.Opts) int {
	command, _ := arguments.String("<command>")
	filename, _ := arguments.String("--filename")
	key, _ := arguments.String("<key>")
	value, _ := arguments.String("<value>")

	switch command {
	case "help":
		fmt.Println(usage)
		return 0
	case "lint":
		return commandLint(arguments, filename)
	case "lsp":
		return commandLSP(arguments)
	case "get", "set", "add", "unset":
	default:
		elogger.Printf("error: %s is not a command. See 'sshd-config help'", command)
		return 1
	}

	if key == "" {
		elogger.Printf("error: %s requires a <key>", command)
		return 1
	}
	if (command == "set" || command == "add") && value == "" {
		elogger.Printf("error: %s requires a <key> and a <value>", command)
		return 1
	}

	cfg, err := sshdconfig.ReadFile(filename)
	if err != nil {
		elogger.Printf("error: %s", err)
		return 1
	}

	switch command {
	case "get":
		for _, v := range cfg.Get(key) {
			logger.Print(v)
		}
		return 0
	case "set":
		cfg.Set(key, value)
	case "add":
		cfg.Add(key, value)
	case "unset":
		cfg.Unset(key)
	}
	if err := cfg.WriteFile(filename); err != nil {
		elogger.Printf("error: %s", err)
		return 1
	}
	return 0
}

func commandLint(arguments docopt.Opts, filename string) int {
	distro := lint.DetectDistro(osRelease)
	if id, _ := arguments.String("--distro"); id != "" {
		d, err := lint.LookupDistro(id)
		if err != nil {
			elogger.Printf("error: %s", err)
			return 1
		}
		distro = d
	}
	strict, _ := arguments.Bool("--strict")
	root, _ := arguments.String("--root")

	findings, err := lint.File(filename, lint.Options{Distro: distro, Root: root})
	if err != nil {
		elogger.Printf("error: %s", err)
		return 1
	}
	for _, f := range findings {
		elogger.Print(f)
	}
	if lint.HasErrors(findings, strict) {
		return 1
	}
	return 0
}

// stdio joins stdin and stdout into one connection for the language server.
type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error {
	os.Stdin.Close()
	return os.Stdout.Close()
}

func commandLSP(arguments docopt.Opts) int {
	var distro *lint.Distro
	if id, _ := arguments.String("--distro"); id != "" {
		d, err := lint.LookupDistro(id)
		if err != nil {
			elogger.Printf("error: %s", err)
			return 1
		}
		distro = d
	}
	root, _ := arguments.String("--root")
	if root != "" {
		abs, err := filepath.Abs(root)
		if err != nil {
			elogger.Printf("error: %s", err)
			return 1
		}
		root = abs
	}
	s := lsp.New(lsp.Options{
		Distro:    distro,
		Root:      root,
		OSRelease: osRelease,
		Log:       log.New(os.Stderr, "sshd-config lsp: ", log.LstdFlags),
	})
	return s.Serve(context.Background(), stdio{})
}
