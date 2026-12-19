//go:build unix

package step

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fakeStep(t *testing.T, script string) string {
	t.Helper()
	dir, tmp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "step"), []byte("#!/bin/sh\nset -eu\necho \"$2\" >> \"$PATH/calls\"\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("TMPDIR", tmp)
	t.Cleanup(func() {
		if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
			t.Errorf("temporary files left behind: %v, %v", files, err)
		}
	})
	return dir
}

func TestCancelTokenKillsProcessGroup(t *testing.T) {
	dir := fakeStep(t, `
[ "$2" = token ] || exit 0
[ "$(/bin/cat "${11}")" = test-password ]
(/bin/sleep 0.4; echo survived > "$PATH/child") &
echo $$ > "$PATH/pid"
wait
`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		client := StepClient{ProvisionerPassword: "test-password"}
		_, err := client.IssueCertificate(ctx, "host.test", nil, 0, "")
		done <- err
	}()

	deadline := time.Now().Add(3 * time.Second)
	var pid int
	for pid == 0 {
		data, _ := os.ReadFile(filepath.Join(dir, "pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		if time.Now().After(deadline) {
			t.Fatal("fake token command did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not unblock step")
	}
	if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
		t.Fatalf("step process was not reaped: %v", err)
	}
	// The child inherits both output pipes. A surviving child writes before
	// closing them, so Run would observe EOF only after the marker exists.
	if _, err := os.Stat(filepath.Join(dir, "child")); !os.IsNotExist(err) {
		t.Fatal("child survived cancellation")
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "root\ntoken\n" {
		t.Fatalf("unexpected commands: %q", calls)
	}
}

func TestStepRespectsParentDeadline(t *testing.T) {
	for _, stage := range []string{"root", "certificate", "revoke", "p12"} {
		t.Run(stage, func(t *testing.T) {
			dir := fakeStep(t, `
if [ "$2" = "$STAGE" ]; then
	echo "certificate with serial number '42' is already revoked" >&2
	echo "authorized maximum certificate duration of 1h" >&2
	exec /bin/sleep 5
fi
echo eyTest
`)
			t.Setenv("STAGE", stage)
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			client := StepClient{}
			var err error
			switch stage {
			case "revoke":
				err = client.RevokeCertificate(ctx, "42")
			case "p12":
				_, err = client.CreatePFX(ctx, "cert", "key", "", "password")
			default:
				_, err = client.IssueCertificate(ctx, "host.test", nil, 2, "")
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if !errors.Is(err, context.DeadlineExceeded) || !strings.HasSuffix(string(calls), stage+"\n") {
				t.Fatalf("commands %q returned %v", calls, err)
			}
		})
	}
}

func TestStepErrorsAndConfirmedRevocation(t *testing.T) {
	fakeStep(t, `
if [ "$2" = "$STAGE" ]; then
	echo "test-password eySecretToken" >&2
	echo "certificate with serial number '42' is already revoked"
	exit 1
fi
echo eySecretToken
`)
	client := StepClient{ProvisionerPassword: "test-password"}
	for _, stage := range []string{"root", "token", "certificate", "p12", "revoke"} {
		t.Setenv("STAGE", stage)
		var err error
		switch stage {
		case "p12":
			_, err = client.CreatePFX(t.Context(), "cert", "key", "", "test-password")
		case "revoke":
			err = client.RevokeCertificate(t.Context(), "43")
		default:
			_, err = client.IssueCertificate(t.Context(), "host.test", nil, 0, "")
		}
		if err == nil || err.Error() != "step "+stage+" command failed" {
			t.Errorf("%s: unexpected error %v", stage, err)
		}
	}
	if err := client.RevokeCertificate(t.Context(), "42"); err != nil {
		t.Fatalf("known revocation not recognized: %v", err)
	}
}
