// Author: by zt

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
)

// CLIResult is the captured result of one non-interactive CLI invocation.
type CLIResult struct {
	ExitCode int
	Output   string
}

// Runner runs the bundled CLI with stdin closed so it can never prompt for
// passwords, verification codes, or system dependency installation.
type Runner interface {
	Run(ctx context.Context, executable string, args ...string) CLIResult
}

// execRunner executes the CLI through the operating system process API.
type execRunner struct{}

func (execRunner) Run(ctx context.Context, executable string, args ...string) CLIResult {
	cmd := exec.CommandContext(ctx, executable, args...)
	// CombinedOutput assigns one merged writer for stdout and stderr, avoiding
	// concurrent writes to a shared bytes.Buffer.
	cmd.Stdin = nil
	configureCommand(cmd)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return CLIResult{ExitCode: 0, Output: string(out)}
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return CLIResult{ExitCode: exitErr.ExitCode(), Output: string(out)}
	}
	return CLIResult{ExitCode: -1, Output: string(out) + "\n" + err.Error()}
}

func fileIsExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func fileMatchesContents(path string, expected []byte) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(expected)) {
		return false
	}
	contents, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	return err == nil && bytes.Equal(contents, expected)
}
