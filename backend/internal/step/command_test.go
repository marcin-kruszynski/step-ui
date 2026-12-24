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
	// The parent deadline can expire before the first process even starts.
	// TestStepRequestCancellation covers timeouts at specific CLI stages.
	fakeStep(t, "exec /bin/sleep 5\n")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	client := StepClient{}
	if err := client.RevokeCertificate(ctx, "42"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected parent deadline, got %v", err)
	}
}

func TestStepErrorsAndConfirmedRevocation(t *testing.T) {
	fakeStep(t, `
if [ "$2" = "$STAGE" ]; then
	if [ "$3" != 42 ] || [ "$MIXED" = yes ]; then echo "test-password eySecretToken" >&2; fi
	echo "certificate with serial number '42' is already revoked"
	exit 1
fi
echo eySecretToken
`)
	t.Setenv("MIXED", "yes")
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
	if err := client.RevokeCertificate(t.Context(), "42"); err == nil {
		t.Fatal("mixed confirmation accepted")
	}
	t.Setenv("MIXED", "no")
	if err := client.RevokeCertificate(t.Context(), "42"); err != nil {
		t.Fatalf("known revocation not recognized: %v", err)
	}
}

func TestStepWaitDelay(t *testing.T) {
	// The CLI exits immediately, but its child keeps stdout open past WaitDelay.
	dir := fakeStep(t, `
case "$2" in
  root) printf '%s' "$ROOT" > "$3"; exit 0 ;;
  token)
    if [ "$MODE" = partial ]; then
      printf eyPartial
    else
      echo eyTest
      exit 0
    fi ;;
  certificate)
    case "$MODE" in
      missing) ;;
      corrupt) echo invalid > "$4" ;;
      *) /bin/cat "$PATH/leaf" > "$4" ;;
    esac
    /bin/cat "$PATH/key" > "$5" ;;
  revoke) ;;
  *) exit 1 ;;
esac
/bin/sleep 2 &
if [ "$MODE" = failed ]; then exit 1; fi
exit 0
`)
	bundle := testCertBundle(t)
	for name, data := range map[string][]byte{"leaf": bundle.CertPEM, "key": bundle.KeyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	client := StepClient{CARootFingerprint: os.Getenv("PIN")}
	for _, mode := range []string{"issued", "missing", "corrupt", "failed"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("MODE", mode)
			got, err := client.IssueCertificate(t.Context(), "host.test", nil, 0, "ec-p256")
			if mode == "issued" {
				if err != nil || got.Serial != "3" {
					t.Fatal("lost confirmed certificate")
				}
			} else if err == nil || got != nil {
				t.Fatal("unexpected issuance success")
			}
		})
	}
	t.Run("revoked", func(t *testing.T) {
		t.Setenv("MODE", "revoked")
		if err := client.RevokeCertificate(t.Context(), "3"); err != nil {
			t.Fatal("lost confirmed revocation")
		}
	})
	t.Run("partial token", func(t *testing.T) {
		t.Setenv("MODE", "partial")
		if err := client.RevokeCertificate(t.Context(), "3"); err == nil {
			t.Fatal("accepted incomplete token")
		}
		calls, err := os.ReadFile(filepath.Join(dir, "calls"))
		if err != nil || !strings.HasSuffix(string(calls), "root\ntoken\n") {
			t.Fatal("expected to stop at token generation")
		}
	})
}

func TestStepRejectsTruncatedToken(t *testing.T) {
	dir := fakeStep(t, `
if [ "$2" = token ]; then
  printf 'ey%070000d' 1
fi
`)
	client := StepClient{}
	if err := client.RevokeCertificate(t.Context(), "3"); err == nil {
		t.Fatal("accepted truncated token")
	}
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil || string(calls) != "root\ntoken\n" {
		t.Fatal("expected to stop at token generation")
	}
}
