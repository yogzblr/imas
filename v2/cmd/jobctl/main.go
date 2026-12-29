// Command jobctl is a test tool that stands in for the job backend. It is not
// installed on managed hosts.
//
// Each command lives in its own file and registers itself in an init function.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

type command struct {
	usage string
	run   func(args []string, stdout io.Writer) error
}

var commands = map[string]command{}

func register(name, usage string, run func([]string, io.Writer) error) {
	if _, dup := commands[name]; dup {
		panic("jobctl: command registered twice: " + name)
	}
	commands[name] = command{usage, run}
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "jobctl:", err)
		}
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) > 0 {
		if c, ok := commands[args[0]]; ok {
			return c.run(args[1:], stdout)
		}
	}
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(commands)) {
		lines = append(lines, "  jobctl "+name+" "+commands[name].usage)
	}
	return errors.New("usage:\n" + strings.Join(lines, "\n"))
}

// parse reads the flags and refuses left-over arguments beyond want.
func parse(fs *flag.FlagSet, args []string, want int) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != want {
		return fmt.Errorf("%s: expected %d arguments, got %d", fs.Name(), want, fs.NArg())
	}
	return nil
}

// list collects a flag that may be given more than once.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }
