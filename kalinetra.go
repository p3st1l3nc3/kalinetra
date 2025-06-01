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

func main() {
	// Print compatibility notice
	fmt.Println("Note: This is a compatibility wrapper. For the full version, install:")
	fmt.Println("go install github.com/S13ND3R/kalinetra/cmd/kalinetra@latest")
	fmt.Println()

	// Try to find and execute the kalinetra command
	kalinetraCmd, err := exec.LookPath("kalinetra")
	if err != nil {
		// If not found in PATH, try to find it relative to this binary
		execPath, err := os.Executable()
		if err == nil {
			kalinetraCmd = filepath.Join(filepath.Dir(execPath), "kalinetra")
			if _, err := os.Stat(kalinetraCmd); err != nil {
				kalinetraCmd = ""
			}
		}
	}

	if kalinetraCmd == "" {
		fmt.Println("Error: Could not execute kalinetra command.")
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