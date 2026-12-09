package weights

import (
	"encoding/binary"
	"math"
	"math/rand"
	"testing"

	"github.com/itskirbover/modelwarden/internal/formats"
	"github.com/itskirbover/modelwarden/internal/model"
)

func packF32(vals []float32) []byte {
	b := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(b[i*4:(i+1)*4], math.Float32bits(v))
	}
	return b
}

func TestAnalyzeTensorsDetectsNaNAndSpikeOutlier(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	normal := make([]float32, 1024)
	for i := range normal {
		normal[i] = float32(rng.NormFloat64() * 0.05)
	}
	spiked := append([]float32(nil), normal...)
	spiked[100] = 500.0

	withNaN := append([]float32(nil), normal...)
	withNaN[5] = float32(math.NaN())

	tensors := []formats.RawTensor{
		{Name: "clean.weight", DType: "F32", Shape: []int64{32, 32}, Data: packF32(normal)},
		{Name: "spiked.weight", DType: "F32", Shape: []int64{32, 32}, Data: packF32(spiked)},
		{Name: "corrupt.weight", DType: "F32", Shape: []int64{32, 32}, Data: packF32(withNaN)},
	}

	stats, findings := AnalyzeTensors("test.safetensors", tensors, 10000)
	if len(stats) != 3 {
		t.Fatalf("expected 3 tensor stats, got %d", len(stats))
	}
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	if !seen["MW-WGT-001"] || !seen["MW-WGT-002"] {
		t.Fatalf("expected MW-WGT-001 (NaN) and MW-WGT-002 (spike), got %+v", findings)
	}
}

func TestScoreFindingsExplainable(t *testing.T) {
	safe := ScoreFindings(nil)
	if safe.Score != 0 || safe.Rating != "SAFE" {
		t.Fatalf("expected SAFE(0), got %+v", safe)
	}

	singleCrit := ScoreFindings([]model.Finding{
		{RuleID: "MW-PKL-001", Severity: model.SeverityCritical, Title: "OS RCE"},
	})
	if singleCrit.Score != 80 || singleCrit.Rating != "CRITICAL" {
		t.Fatalf("expected single CRITICAL finding to rate CRITICAL(80), got %+v", singleCrit)
	}

	findings := []model.Finding{
		{RuleID: "MW-PKL-001", Severity: model.SeverityCritical, Title: "OS RCE"},
		{RuleID: "MW-META-001", Severity: model.SeverityHigh, Title: "Leaked Token"},
	}
	risk := ScoreFindings(findings)
	if risk.Score != 100 || risk.Rating != "CRITICAL" {
		t.Fatalf("expected CRITICAL(100), got %+v", risk)
	}
	if len(risk.Contributions) != 2 {
		t.Fatalf("expected 2 score contributions, got %d", len(risk.Contributions))
	}
}

func TestFloat16Conversion(t *testing.T) {
	// 0x3C00 == 1.0 in IEEE 754 binary16
	if got := float16ToFloat64(0x3C00); math.Abs(got-1.0) > 1e-6 {
		t.Errorf("expected 1.0, got %f", got)
	}
	// 0xC000 == -2.0 in IEEE 754 binary16
	if got := float16ToFloat64(0xC000); math.Abs(got-(-2.0)) > 1e-6 {
		t.Errorf("expected -2.0, got %f", got)
	}
	// 0x7E00 == NaN
	if got := float16ToFloat64(0x7E00); !math.IsNaN(got) {
		t.Errorf("expected NaN, got %f", got)
	}
}

func TestComputeStatsExtremeFiniteNoOverflow(t *testing.T) {
	vals := make([]float64, 128)
	for i := range vals {
		vals[i] = 1e100
	}
	vals[0] = 1e200

	st := computeStats("huge.weight", "F64", []int64{128}, 128, vals)
	if math.IsNaN(st.Kurtosis) || math.IsInf(st.Kurtosis, 0) {
		t.Fatalf("expected finite kurtosis on extreme float64 values, got %v", st.Kurtosis)
	}
	if math.IsNaN(st.L2Norm) || math.IsInf(st.L2Norm, 0) {
		t.Fatalf("expected finite L2Norm on extreme float64 values, got %v", st.L2Norm)
	}
	if st.MaxAbsZScore < 10.0 {
		t.Fatalf("expected large Z-score for 1e200 outlier, got %v", st.MaxAbsZScore)
	}
}
