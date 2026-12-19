//go:build !unix

package step

import "os/exec"

// Use CommandContext's default process cancellation on other platforms.
func configureProcess(cmd *exec.Cmd) {}
