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
type stepOutput []byte

func (b *stepOutput) Write(p []byte) (int, error) {
	const limit = 64 << 10
	*b = append(*b, p[:min(len(p), limit-len(*b))]...)
	return len(p), nil
}

func runStep(ctx context.Context, args ...string) ([]byte, error) {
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
	// A successful exit can race cancellation. Keep the confirmed result so
	// callers can record it before deciding whether to deliver a response.
	if err == nil || (cmd.ProcessState != nil && cmd.ProcessState.Success() && errors.Is(err, ctx.Err())) {
		return output, nil
	}
	if ctx.Err() != nil {
		// Partial output from a killed command is never confirmation.
		return nil, fmt.Errorf("step %s command failed: %w", args[1], ctx.Err())
	}
	return output, fmt.Errorf("step %s command failed", args[1])
}
