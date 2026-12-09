package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDemoScanInspectAndFailOn(t *testing.T) {
	dir := t.TempDir()
	demoDir := filepath.Join(dir, "models")
	htmlPath := filepath.Join(dir, "report.html")
	sarifPath := filepath.Join(dir, "report.sarif")

	// 1. Run demo subcommand
	var out, errBuf bytes.Buffer
	code := run([]string{"demo", "--out", demoDir, "--html", htmlPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("demo exited with %d: stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "benign_linear.safetensors") || !strings.Contains(out.String(), "malicious_rce.pt") {
		t.Errorf("demo output missing expected artifacts:\n%s", out.String())
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Fatalf("expected HTML report at %s: %v", htmlPath, err)
	}

	// 2. Scan with --fail-on high should return exit code 1 and write SARIF
	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", "--format", "sarif", "--out", sarifPath, "--fail-on", "high", demoDir}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1 on --fail-on high, got %d (stderr=%s)", code, errBuf.String())
	}
	rawSarif, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(rawSarif), "MW-GGUF-004") {
		t.Fatalf("expected SARIF output containing MW-GGUF-004, err=%v", err)
	}

	// 3. Scan benign file alone with --fail-on low should return exit code 0
	out.Reset()
	errBuf.Reset()
	benign := filepath.Join(demoDir, "benign_linear.safetensors")
	code = run([]string{"scan", "--fail-on", "low", benign}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit code 0 for benign model, got %d:\n%s", code, out.String())
	}

	// 4. Inspect malicious pickle shows opcode disassembly
	out.Reset()
	errBuf.Reset()
	code = run([]string{"inspect", filepath.Join(demoDir, "obfuscated_stack.pkl")}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("inspect exited with %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "STACK_GLOBAL") {
		t.Errorf("expected STACK_GLOBAL in inspect output:\n%s", out.String())
	}
}
