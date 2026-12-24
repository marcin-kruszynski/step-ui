package step

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// Keep enough output for a token or a known CA diagnostic. Never put raw
// output or the command line (which includes a token) in an error.
type stepOutput struct {
	data      []byte
	truncated bool
}

func (b *stepOutput) Write(p []byte) (int, error) {
	const limit = 64 << 10
	n := min(len(p), limit-len(b.data))
	b.data = append(b.data, p[:n]...)
	if n < len(p) {
		b.truncated = true
	}
	return len(p), nil
}

func runStep(ctx context.Context, args ...string) ([]byte, error) {
	return runCommand(ctx, nil, args...)
}

// A launch failure cannot have reached the authority. Once the process
// exists, only a definite result can resolve a revocation.
func runCommand(ctx context.Context, started *bool, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "step", args...)
	configureProcess(cmd)
	// Bound the wait for inherited output pipes even if a helper outlives step.
	cmd.WaitDelay = time.Second
	var output stepOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	err := cmd.Run()
	if started != nil {
		*started = cmd.Process != nil
	}
	if err == nil {
		if args[1] == "token" && output.truncated {
			return nil, fmt.Errorf("step token output exceeded the size limit")
		}
		return output.data, nil
	}
	// WaitDelay closes inherited pipes. Don't signal the group after Wait
	// has reaped its leader, since its numeric ID may have been reused.
	// Keep confirmed CA results, but never trust incomplete token output.
	if cmd.ProcessState != nil && cmd.ProcessState.Success() && (errors.Is(err, exec.ErrWaitDelay) || errors.Is(err, ctx.Err())) {
		switch args[1] {
		case "certificate", "sign", "revoke":
			return nil, nil
		}
	}
	if output.truncated {
		return nil, fmt.Errorf("step %s command failed", args[1])
	}
	if ctx.Err() != nil {
		// Partial output from a killed command is never confirmation.
		return nil, fmt.Errorf("step %s command failed: %w", args[1], ctx.Err())
	}
	return output.data, fmt.Errorf("step %s command failed", args[1])
}
