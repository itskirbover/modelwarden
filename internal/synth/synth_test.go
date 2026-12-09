package synth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/itskirbover/modelwarden/internal/formats"
	"github.com/itskirbover/modelwarden/internal/model"
)

func TestGenerateDemoSuite(t *testing.T) {
	dir := t.TempDir()
	fixtures, err := GenerateDemoSuite(dir)
	if err != nil {
		t.Fatalf("GenerateDemoSuite failed: %v", err)
	}
	if len(fixtures) != 6 {
		t.Fatalf("expected 6 fixtures, got %d", len(fixtures))
	}

	wantFormats := map[string]model.Format{
		"benign_linear.safetensors":    model.FormatSafetensors,
		"malicious_rce.pt":             model.FormatPyTorch,
		"obfuscated_stack.pkl":         model.FormatPickle,
		"ssti_chat.gguf":               model.FormatGGUF,
		"poisoned_weights.safetensors": model.FormatSafetensors,
		"object_array.npz":             model.FormatNumPyNPZ,
	}

	for name, wantFmt := range wantFormats {
		p := filepath.Join(dir, name)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing generated file %s: %v", name, err)
		}
		if got := formats.DetectFormat(p, raw); got != wantFmt {
			t.Errorf("%s: expected format %s, got %s", name, wantFmt, got)
		}
	}
}
