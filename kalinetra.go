// Package main provides a backward compatibility wrapper for kalinetra
// This allows users to install with: go install github.com/S13ND3R/kalinetra@latest
// while the main functionality is in cmd/kalinetra
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	Version = "2.0.0"
	Author  = "S13ND3R"
)

func main() {
	// Print compatibility notice
	fmt.Println("Note: This is a compatibility wrapper. For the full version, install:")
	fmt.Println("go install github.com/S13ND3R/kalinetra/cmd/kalinetra@latest")
	fmt.Println()

	// Get the current executable path to avoid infinite recursion
	currentExec, err := os.Executable()
	if err != nil {
		fmt.Println("Error: Could not determine current executable path")
		os.Exit(1)
	}
	currentExec, _ = filepath.EvalSymlinks(currentExec)

	// Try to find the kalinetra command, but avoid calling ourselves
	var kalinetraCmd string

	// First try to find in PATH, excluding our own executable
	if path, err := exec.LookPath("kalinetra"); err == nil {
		if absPath, err := filepath.Abs(path); err == nil {
			if absPath != currentExec {
				kalinetraCmd = path
			}
		}
	}

	// If not found in PATH or it's ourselves, try relative to this binary
	if kalinetraCmd == "" {
		execDir := filepath.Dir(currentExec)
		candidatePath := filepath.Join(execDir, "kalinetra")
		if candidatePath != currentExec {
			if _, err := os.Stat(candidatePath); err == nil {
				kalinetraCmd = candidatePath
			}
		}
	}

	if kalinetraCmd == "" {
		fmt.Println("Error: Could not find kalinetra command.")
		fmt.Println("Please install the full version with:")
		fmt.Println("go install github.com/S13ND3R/kalinetra/cmd/kalinetra@latest")
		os.Exit(1)
	}

	// Execute the actual kalinetra command with all arguments
	cmd := exec.Command(kalinetraCmd, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			os.Exit(exitError.ExitCode())
		}
		os.Exit(1)
	}
}
