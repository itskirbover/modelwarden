package pickle

import (
	"bytes"
	"strings"
	"testing"

	"github.com/itskirbover/modelwarden/internal/model"
)

func TestAnalyzeGlobalReduceRCE(t *testing.T) {
	// Protocol 2: GLOBAL os system, SHORT_BINUNICODE "echo demo", TUPLE1, REDUCE, STOP
	var buf bytes.Buffer
	buf.Write([]byte{0x80, 0x02})
	buf.WriteString("cos\nsystem\n")
	buf.Write([]byte{0x8c, 9})
	buf.WriteString("echo demo")
	buf.Write([]byte{0x85, 'R', '.'})

	res := Analyze(buf.Bytes(), "payload.pkl")
	if res.Disassembly.Protocol != 2 {
		t.Fatalf("expected protocol 2, got %d", res.Disassembly.Protocol)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected CRITICAL finding for os.system, got none")
	}
	f := res.Findings[0]
	if f.Severity != model.SeverityCritical {
		t.Errorf("expected CRITICAL, got %s", f.Severity)
	}
	if !strings.Contains(f.Evidence, "os.system") || !strings.Contains(f.Evidence, "echo demo") {
		t.Errorf("expected evidence to include callable and REDUCE arg, got %q", f.Evidence)
	}
}

func TestAnalyzeStackGlobalMemoizedEval(t *testing.T) {
	// Protocol 4: SHORT_BINUNICODE "builtins", MEMOIZE, SHORT_BINUNICODE "eval", STACK_GLOBAL,
	// SHORT_BINUNICODE "__import__('os')", TUPLE1, REDUCE, STOP
	var buf bytes.Buffer
	buf.Write([]byte{0x80, 0x04})
	buf.Write([]byte{0x8c, 8})
	buf.WriteString("builtins")
	buf.WriteByte(0x94) // MEMOIZE -> 0
	buf.Write([]byte{0x8c, 4})
	buf.WriteString("eval")
	buf.WriteByte(0x93) // STACK_GLOBAL
	buf.Write([]byte{0x8c, 16})
	buf.WriteString("__import__('os')")
	buf.Write([]byte{0x85, 'R', '.'})

	res := Analyze(buf.Bytes(), "obf.pkl")
	foundCritical := false
	for _, f := range res.Findings {
		if f.RuleID == "MW-PKL-001" && f.Severity == model.SeverityCritical && strings.Contains(f.Title, "builtins.eval") {
			foundCritical = true
		}
	}
	if !foundCritical {
		t.Fatalf("expected CRITICAL builtins.eval finding via STACK_GLOBAL, got %+v", res.Findings)
	}
}

func TestAnalyzeObfuscatedGetattrAndExt(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0x80, 0x04})
	buf.WriteString("cbuiltins\ngetattr\n")
	buf.Write([]byte{0x82, 0x01}) // EXT1 code=1
	buf.WriteByte('.')
	buf.WriteString("extra")

	res := Analyze(buf.Bytes(), "trick.pkl")
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"MW-PKL-002", "MW-PKL-004", "MW-PKL-005"} {
		if !seen[want] {
			t.Errorf("expected rule %s in findings, got %+v", want, res.Findings)
		}
	}
}

func TestAnalyzeBenignTorchAllowlist(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0x80, 0x02})
	buf.WriteString("ccollections\nOrderedDict\n")
	buf.Write([]byte{')', 'R', '.'})

	res := Analyze(buf.Bytes(), "benign.pkl")
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for benign OrderedDict pickle, got %+v", res.Findings)
	}
}

func TestDisassembleUnsignedLengthOverflow(t *testing.T) {
	// BINUNICODE8 with 0xFFFFFFFFFFFFFFFF length must fail safely without integer wraparound.
	payload := []byte{0x80, 0x04, 0x8d, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	res := Analyze(payload, "overflow.pkl")
	if !res.Disassembly.Truncated || !strings.Contains(res.Disassembly.ParseWarning, "exceeds remaining") {
		t.Fatalf("expected truncation warning for 64-bit length overflow, got %+v", res.Disassembly)
	}
	foundMalformed := false
	for _, f := range res.Findings {
		if f.RuleID == "MW-PKL-006" {
			foundMalformed = true
		}
	}
	if !foundMalformed {
		t.Fatalf("expected MW-PKL-006 finding on overflowed BINUNICODE8, got %+v", res.Findings)
	}
}
