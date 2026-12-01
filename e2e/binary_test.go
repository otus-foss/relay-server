package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/app"
	"github.com/otus-foss/relay-server/internal/privacypass"
)

// TestBinary builds cmd/otus-relay and runs it as an operator would: settings in the
// environment, then the healthcheck and keys mirror commands next to it, then SIGTERM.
func TestBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary; skipped with -short")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	ctx := testContext(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "otus-relay")
	build := exec.CommandContext(ctx, goTool, "build", "-o", bin, "../cmd/otus-relay")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	env, _ := baseEnv(t, dir)
	env["RELAY_LISTEN_ADDR"] = "127.0.0.1:" + freePort(t)
	env["RELAY_AUTH"] = "privacypass,static"
	env["RELAY_STATIC_TOKENS"] = staticToken
	env["RELAY_LOG"] = "info"
	run := func(args ...string) (int, string, string) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = append(environ(env), "PATH="+os.Getenv("PATH"))
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := cmd.ProcessState.ExitCode()
		if err != nil && code < 0 {
			t.Fatalf("%v: %v", args, err)
		}
		return code, stdout.String(), stderr.String()
	}

	if code, out, _ := run("version"); code != 0 || strings.TrimSpace(out) != "dev" {
		t.Errorf("version: exit %d, %q", code, out)
	}
	if code, _, stderr := run("frobnicate"); code != app.ExitUsage || !strings.Contains(stderr, "Usage:") {
		t.Errorf("unknown command: exit %d, %q", code, stderr)
	}
	if code, _, _ := run("keys", "mirror"); code != app.ExitError {
		t.Errorf("keys mirror before the first start: exit %d, want %d", code, app.ExitError)
	}

	// Serve, with no command.
	serve := exec.CommandContext(ctx, bin)
	serve.Env = environ(env)
	var stderr syncBuffer
	serve.Stderr = &stderr
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- serve.Wait() }()
	t.Cleanup(func() { _ = serve.Process.Kill() })

	deadline := time.Now().Add(20 * time.Second)
	for {
		code, _, errOut := run("healthcheck")
		if code == 0 {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("relay exited early: %v\n%s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthcheck never passed: %s\nrelay: %s", errOut, stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	code, out, errOut := run("keys", "mirror")
	if code != 0 {
		t.Fatalf("keys mirror: exit %d: %s", code, errOut)
	}
	var mirror privacypass.Directory
	if err := json.Unmarshal([]byte(out), &mirror); err != nil || len(mirror.TokenKeys) == 0 {
		t.Fatalf("keys mirror output %q: %v", out, err)
	}

	if err := serve.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("relay exited with %v after SIGTERM\n%s", err, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("relay did not stop after SIGTERM")
	}
	logs := stderr.String()
	if !strings.Contains(logs, "relay: started") || !strings.Contains(logs, "relay: stopped") {
		t.Errorf("logs lack the start and stop lines:\n%s", logs)
	}
	for _, bad := range []string{"127.0.0.1", staticToken} {
		if strings.Contains(logs, bad) {
			t.Errorf("logs contain %q:\n%s", bad, logs)
		}
	}
	if code, _, _ := run("healthcheck"); code != app.ExitError {
		t.Errorf("healthcheck of a stopped relay: exit %d, want %d", code, app.ExitError)
	}
}

// freePort returns a TCP port on 127.0.0.1 that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}
