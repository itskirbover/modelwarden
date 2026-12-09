package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/itskirbover/modelwarden/internal/formats"
	"github.com/itskirbover/modelwarden/internal/model"
	"github.com/itskirbover/modelwarden/internal/pickle"
	"github.com/itskirbover/modelwarden/internal/weights"
)

// ToolVersion is embedded in all generated reports.
const ToolVersion = "0.1.0"

// Options controls scanner behavior.
type Options struct {
	MaxTensorSamples int
}

var supportedExts = map[string]bool{
	".pkl":         true,
	".pickle":      true,
	".joblib":      true,
	".dill":        true,
	".pt":          true,
	".pth":         true,
	".ckpt":        true,
	".bin":         true,
	".safetensors": true,
	".gguf":        true,
	".npy":         true,
	".npz":         true,
}

// ScanPaths walks each file or directory in targets and produces a unified ScanReport.
func ScanPaths(targets []string, opts Options) (model.ScanReport, error) {
	files, err := collectFiles(targets)
	if err != nil {
		return model.ScanReport{}, err
	}

	report := model.ScanReport{
		ToolName:    "modelwarden",
		ToolVersion: ToolVersion,
		GeneratedAt: time.Now().UTC(),
		Artifacts:   make([]model.ArtifactResult, 0, len(files)),
		Summary: model.ReportSummary{
			BySeverity: map[string]int{
				string(model.SeverityCritical): 0,
				string(model.SeverityHigh):     0,
				string(model.SeverityMedium):   0,
				string(model.SeverityLow):      0,
				string(model.SeverityInfo):     0,
			},
		},
	}

	for _, f := range files {
		res := ScanFile(f, opts)
		report.Artifacts = append(report.Artifacts, res)
		report.Summary.TotalArtifacts++
		report.Summary.TotalFindings += len(res.Findings)
		if res.Risk.Score > report.Summary.HighestRisk {
			report.Summary.HighestRisk = res.Risk.Score
		}
		for _, finding := range res.Findings {
			report.Summary.BySeverity[string(finding.Severity)]++
		}
	}

	return report, nil
}

// ScanFile analyzes a single ML artifact file end-to-end.
func ScanFile(path string, opts Options) model.ArtifactResult {
	res := model.ArtifactResult{
		Path:     path,
		Format:   model.FormatUnknown,
		Metadata: make(map[string]string),
		Findings: []model.Finding{},
	}

	info, err := os.Stat(path)
	if err != nil {
		res.ScanError = err.Error()
		res.Risk = weights.ScoreFindings(nil)
		return res
	}
	res.SizeBytes = info.Size()

	data, err := os.ReadFile(path)
	if err != nil {
		res.ScanError = err.Error()
		res.Risk = weights.ScoreFindings(nil)
		return res
	}

	sum := sha256.Sum256(data)
	res.SHA256 = hex.EncodeToString(sum[:])

	fmtKind := formats.DetectFormat(path, data)
	res.Format = fmtKind

	var parsed formats.ParsedArtifact
	switch fmtKind {
	case model.FormatPickle:
		pklRes := pickle.Analyze(data, path)
		parsed = formats.ParsedArtifact{
			Format: model.FormatPickle,
			Metadata: map[string]string{
				"pickle_protocol":     fmt.Sprintf("%d", pklRes.Disassembly.Protocol),
				"pickle_instructions": fmt.Sprintf("%d", len(pklRes.Disassembly.Instructions)),
			},
			Findings: pklRes.Findings,
		}
	case model.FormatPyTorch:
		parsed = formats.ParsePyTorch(path, data)
	case model.FormatSafetensors:
		parsed = formats.ParseSafetensors(path, data)
	case model.FormatGGUF:
		parsed = formats.ParseGGUF(path, data)
	case model.FormatNumPyNPY:
		parsed = formats.ParseNumPyNPY(path, data)
	case model.FormatNumPyNPZ:
		parsed = formats.ParseNumPyNPZ(path, data)
	default:
		res.Findings = append(res.Findings, model.Finding{
			RuleID:         "MW-FMT-001",
			Title:          "Unrecognized Model Artifact Format",
			Severity:       model.SeverityInfo,
			Category:       model.CategoryFormatIntegrity,
			Location:       path,
			Description:    "File did not match Pickle, PyTorch ZIP, Safetensors, GGUF, or NumPy magic headers.",
			Recommendation: "Confirm whether this file is a supported ML checkpoint.",
		})
	}

	if parsed.Format != "" {
		res.Format = parsed.Format
	}
	for k, v := range parsed.Metadata {
		res.Metadata[k] = v
	}
	res.Findings = append(res.Findings, parsed.Findings...)

	if len(parsed.Tensors) > 0 {
		tStats, wFindings := weights.AnalyzeTensors(path, parsed.Tensors, opts.MaxTensorSamples)
		res.Tensors = tStats
		res.Findings = append(res.Findings, wFindings...)
	}

	// Sort findings by severity descending, then rule ID for deterministic output.
	sort.Slice(res.Findings, func(i, j int) bool {
		ri := model.SeverityRank(res.Findings[i].Severity)
		rj := model.SeverityRank(res.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if res.Findings[i].RuleID != res.Findings[j].RuleID {
			return res.Findings[i].RuleID < res.Findings[j].RuleID
		}
		return res.Findings[i].Location < res.Findings[j].Location
	})

	res.Risk = weights.ScoreFindings(res.Findings)
	return res
}

func collectFiles(targets []string) ([]string, error) {
	seen := make(map[string]bool)
	var files []string

	for _, t := range targets {
		info, err := os.Stat(t)
		if err != nil {
			return nil, fmt.Errorf("stat %q: %w", t, err)
		}
		if !info.IsDir() {
			if !seen[t] {
				seen[t] = true
				files = append(files, t)
			}
			continue
		}

		err = filepath.WalkDir(t, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && p != t {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if supportedExts[ext] && !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %q: %w", t, err)
		}
	}

	sort.Strings(files)
	return files, nil
}
