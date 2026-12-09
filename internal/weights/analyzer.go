package weights

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/itskirbover/modelwarden/internal/formats"
	"github.com/itskirbover/modelwarden/internal/model"
)

// DefaultMaxSamples bounds per-tensor sampling so large multi-GB models scan rapidly.
const DefaultMaxSamples = 100_000

// AnalyzeTensors computes descriptive statistics across extracted floating-point tensors
// and emits findings for NaN/Inf corruption, extreme spike/kurtosis outliers (backdoor or
// bit-flip signatures), dead/constant weight matrices, and cross-layer norm anomalies.
func AnalyzeTensors(path string, tensors []formats.RawTensor, maxSamples int) ([]model.TensorStats, []model.Finding) {
	if maxSamples <= 0 {
		maxSamples = DefaultMaxSamples
	}

	statsList := make([]model.TensorStats, 0, len(tensors))
	var findings []model.Finding

	for _, t := range tensors {
		vals, totalElems, ok := decodeFloats(t.DType, t.Data, maxSamples)
		if !ok {
			continue
		}

		st := computeStats(t.Name, t.DType, t.Shape, totalElems, vals)
		statsList = append(statsList, st)
		loc := fmt.Sprintf("%s#tensor:%s", path, t.Name)

		// 1. NaN / Inf weight corruption
		if st.NaNCount > 0 || st.InfCount > 0 {
			findings = append(findings, model.Finding{
				RuleID:         "MW-WGT-001",
				Title:          fmt.Sprintf("Non-Finite Tensor Weights Detected (%s)", t.Name),
				Severity:       model.SeverityHigh,
				Category:       model.CategoryWeightAnomaly,
				CWE:            "CWE-682",
				Location:       loc,
				Evidence:       fmt.Sprintf("nan=%d inf=%d sampled=%d", st.NaNCount, st.InfCount, st.SampledCount),
				Description:    "Tensor contains NaN or Infinity values, indicating weight poisoning, corrupted quantization, or failed training that can cause denial-of-service or undefined inference outputs.",
				Recommendation: "Verify checkpoint integrity and do not deploy models with non-finite weights.",
			})
		}

		// 2. Extreme heavy-tail / trigger-spike outlier weights
		if st.SampledCount >= 64 && st.StdDev > 1e-12 && st.MaxAbsZScore >= 18.0 && st.Kurtosis >= 50.0 {
			findings = append(findings, model.Finding{
				RuleID:         "MW-WGT-002",
				Title:          fmt.Sprintf("Extreme Weight Outlier Spike / Heavy-Tail Anomaly (%s)", t.Name),
				Severity:       model.SeverityMedium,
				Category:       model.CategoryWeightAnomaly,
				CWE:            "CWE-506",
				Location:       loc,
				Evidence:       fmt.Sprintf("max_|z|=%.2f kurtosis=%.1f min=%.4g max=%.4g std=%.4g", st.MaxAbsZScore, st.Kurtosis, st.Min, st.Max, st.StdDev),
				Description:    "A small subset of weights in this tensor exhibits an extreme Z-score and excess kurtosis far outside normal Gaussian/Xavier distributions. Such spikes can result from targeted bit-flip attacks or injected neural backdoor trigger weights.",
				Recommendation: "Compare weight histograms against a known-good baseline or run model behavioral evaluation before deployment.",
			})
		}

		// 3. Dead / constant large non-bias weight matrix
		lowerName := strings.ToLower(t.Name)
		isBiasOrNorm := strings.Contains(lowerName, "bias") || strings.Contains(lowerName, "norm") || strings.Contains(lowerName, "ln_")
		if !isBiasOrNorm && st.SampledCount >= 256 && st.StdDev == 0 && st.NaNCount == 0 && st.InfCount == 0 {
			findings = append(findings, model.Finding{
				RuleID:         "MW-WGT-003",
				Title:          fmt.Sprintf("Constant / Zero-Variance Weight Matrix (%s)", t.Name),
				Severity:       model.SeverityLow,
				Category:       model.CategoryWeightAnomaly,
				CWE:            "CWE-682",
				Location:       loc,
				Evidence:       fmt.Sprintf("constant_val=%.4g elements=%d", st.Mean, st.TotalElements),
				Description:    "Large weight tensor has zero variance across all sampled elements, suggesting uninitialized, zeroed-out, or tampered model parameters.",
				Recommendation: "Confirm whether this layer is intentionally frozen or corrupted.",
			})
		}
	}

	// 4. Cross-layer RMS outlier detection when >= 3 non-trivial layers exist
	if len(statsList) >= 3 {
		var rmsVals []float64
		var rmsIdx []int
		for i, st := range statsList {
			if st.SampledCount >= 32 && st.NaNCount == 0 && st.InfCount == 0 {
				rms := st.L2Norm / math.Sqrt(float64(st.SampledCount))
				rmsVals = append(rmsVals, rms)
				rmsIdx = append(rmsIdx, i)
			}
		}
		if len(rmsVals) >= 3 {
			meanRMS, stdRMS := meanStd(rmsVals)
			if stdRMS > 1e-12 {
				for j, rms := range rmsVals {
					// Leave-one-out median/mean ratio prevents a single massive outlier from masking itself
					otherSum := 0.0
					for k, v := range rmsVals {
						if k != j {
							otherSum += v
						}
					}
					otherMean := otherSum / float64(len(rmsVals)-1)
					if otherMean > 1e-9 && rms/otherMean >= 20.0 {
						st := statsList[rmsIdx[j]]
						findings = append(findings, model.Finding{
							RuleID:         "MW-WGT-004",
							Title:          fmt.Sprintf("Cross-Layer Magnitude Outlier (%s)", st.Name),
							Severity:       model.SeverityMedium,
							Category:       model.CategoryWeightAnomaly,
							CWE:            "CWE-506",
							Location:       fmt.Sprintf("%s#tensor:%s", path, st.Name),
							Evidence:       fmt.Sprintf("layer_rms=%.4g peer_mean_rms=%.4g ratio=%.1fx (overall_mean=%.4g)", rms, otherMean, rms/otherMean, meanRMS),
							Description:    "This layer's root-mean-square weight magnitude is >20x larger than peer layers in the same artifact, which can indicate Trojan weight scaling or uncalibrated layer tampering.",
							Recommendation: "Audit layer provenance and validate inference outputs on clean and adversarial benchmarks.",
						})
					}
				}
			}
		}
	}

	return statsList, findings
}

func computeStats(name, dtype string, shape []int64, totalElems int64, vals []float64) model.TensorStats {
	st := model.TensorStats{
		Name:          name,
		DType:         dtype,
		Shape:         shape,
		TotalElements: totalElems,
		SampledCount:  len(vals),
	}

	finite := make([]float64, 0, len(vals))
	zeros := 0
	for _, v := range vals {
		if math.IsNaN(v) {
			st.NaNCount++
			continue
		}
		if math.IsInf(v, 0) {
			st.InfCount++
			continue
		}
		if v == 0 {
			zeros++
		}
		finite = append(finite, v)
	}

	if len(finite) == 0 {
		return st
	}

	st.ZeroFraction = float64(zeros) / float64(len(finite))
	minV, maxV := finite[0], finite[0]
	maxAbs := 0.0
	for _, v := range finite {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		if a := math.Abs(v); a > maxAbs {
			maxAbs = a
		}
	}

	n := float64(len(finite))
	st.Min = minV
	st.Max = maxV

	if maxAbs == 0 {
		return st
	}

	// Scale by maxAbs before squaring/4th-powering to avoid Inf/NaN overflow on extreme finite values (e.g. 1e200).
	scaledSum := 0.0
	scaledSumSq := 0.0
	for _, v := range finite {
		sv := v / maxAbs
		scaledSum += sv
		scaledSumSq += sv * sv
	}
	scaledMean := scaledSum / n
	st.Mean = scaledMean * maxAbs
	st.L2Norm = math.Sqrt(scaledSumSq) * maxAbs

	m2 := 0.0
	m4 := 0.0
	for _, v := range finite {
		d := v/maxAbs - scaledMean
		d2 := d * d
		m2 += d2
		m4 += d2 * d2
	}
	scaledVar := m2 / n
	scaledStd := math.Sqrt(scaledVar)
	st.StdDev = scaledStd * maxAbs

	if scaledStd > 1e-12 {
		maxZ := 0.0
		for _, v := range finite {
			z := math.Abs(v/maxAbs-scaledMean) / scaledStd
			if z > maxZ {
				maxZ = z
			}
		}
		st.MaxAbsZScore = maxZ
		// Excess kurtosis (Gaussian = 0), invariant to positive scale factor maxAbs.
		st.Kurtosis = (m4/n)/(scaledVar*scaledVar) - 3.0
	}

	return st
}

func meanStd(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	sq := 0.0
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(vals)))
}

func decodeFloats(dtype string, raw []byte, maxSamples int) ([]float64, int64, bool) {
	var elemBytes int
	switch dtype {
	case "F32":
		elemBytes = 4
	case "F64":
		elemBytes = 8
	case "F16", "BF16":
		elemBytes = 2
	default:
		return nil, 0, false
	}

	total := len(raw) / elemBytes
	if total == 0 {
		return nil, 0, true
	}

	step := 1
	if total > maxSamples {
		step = total / maxSamples
	}
	out := make([]float64, 0, min(total, maxSamples))
	for i := 0; i < total && len(out) < maxSamples; i += step {
		off := i * elemBytes
		switch dtype {
		case "F32":
			bits := binary.LittleEndian.Uint32(raw[off : off+4])
			out = append(out, float64(math.Float32frombits(bits)))
		case "F64":
			bits := binary.LittleEndian.Uint64(raw[off : off+8])
			out = append(out, math.Float64frombits(bits))
		case "BF16":
			bits := uint32(binary.LittleEndian.Uint16(raw[off:off+2])) << 16
			out = append(out, float64(math.Float32frombits(bits)))
		case "F16":
			bits := binary.LittleEndian.Uint16(raw[off : off+2])
			out = append(out, float16ToFloat64(bits))
		}
	}
	return out, int64(total), true
}

// float16ToFloat64 converts IEEE 754 binary16 bits to float64 without external deps.
func float16ToFloat64(h uint16) float64 {
	sign := uint32((h >> 15) & 0x1)
	exp := uint32((h >> 10) & 0x1f)
	frac := uint32(h & 0x3ff)

	if exp == 0 {
		if frac == 0 {
			if sign == 1 {
				return math.Copysign(0, -1)
			}
			return 0
		}
		// Subnormal binary16
		v := math.Ldexp(float64(frac), -24)
		if sign == 1 {
			return -v
		}
		return v
	}
	if exp == 0x1f {
		if frac == 0 {
			if sign == 1 {
				return math.Inf(-1)
			}
			return math.Inf(1)
		}
		return math.NaN()
	}

	// Normal binary16 -> binary32
	f32Bits := (sign << 31) | ((exp + (127 - 15)) << 23) | (frac << 13)
	return float64(math.Float32frombits(f32Bits))
}
