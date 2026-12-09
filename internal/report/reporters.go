package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
)

// WriteTerminal renders a human-friendly summary and findings table.
func WriteTerminal(w io.Writer, rep model.ScanReport) error {
	fmt.Fprintf(w, "ModelWarden v%s — Offline ML Model Security Report\n", rep.ToolVersion)
	fmt.Fprintf(w, "Scanned: %d artifact(s) | Findings: %d | Highest Risk: %d/100\n",
		rep.Summary.TotalArtifacts, rep.Summary.TotalFindings, rep.Summary.HighestRisk)
	fmt.Fprintf(w, "Severity Breakdown: CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d  INFO=%d\n",
		rep.Summary.BySeverity["CRITICAL"],
		rep.Summary.BySeverity["HIGH"],
		rep.Summary.BySeverity["MEDIUM"],
		rep.Summary.BySeverity["LOW"],
		rep.Summary.BySeverity["INFO"],
	)
	fmt.Fprintln(w, strings.Repeat("=", 78))

	for _, art := range rep.Artifacts {
		shortHash := art.SHA256
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		fmt.Fprintf(w, "\n[%s %3d/100] %s (%s, %d bytes, sha256:%s)\n",
			art.Risk.Rating, art.Risk.Score, art.Path, art.Format, art.SizeBytes, shortHash)

		if art.ScanError != "" {
			fmt.Fprintf(w, "  ERROR: %s\n", art.ScanError)
			continue
		}

		if len(art.Findings) == 0 {
			fmt.Fprintln(w, "  OK: No security or weight integrity anomalies detected.")
		} else {
			for _, f := range art.Findings {
				cweTag := ""
				if f.CWE != "" {
					cweTag = " [" + f.CWE + "]"
				}
				fmt.Fprintf(w, "  - [%s] %s%s: %s\n", f.Severity, f.RuleID, cweTag, f.Title)
				fmt.Fprintf(w, "      Location : %s\n", f.Location)
				if f.Evidence != "" {
					fmt.Fprintf(w, "      Evidence : %s\n", f.Evidence)
				}
				fmt.Fprintf(w, "      Action   : %s\n", f.Recommendation)
			}
		}

		if len(art.Tensors) > 0 {
			fmt.Fprintf(w, "  Tensors Analyzed (%d):\n", len(art.Tensors))
			limit := min(len(art.Tensors), 8)
			for i := 0; i < limit; i++ {
				t := art.Tensors[i]
				fmt.Fprintf(w, "    * %-24s dtype=%-4s n=%-7d mean=% .4g std=%.4g max|z|=%.2f kurt=%.1f nan=%d\n",
					t.Name, t.DType, t.TotalElements, t.Mean, t.StdDev, t.MaxAbsZScore, t.Kurtosis, t.NaNCount)
			}
			if len(art.Tensors) > limit {
				fmt.Fprintf(w, "    ... and %d more tensor(s)\n", len(art.Tensors)-limit)
			}
		}
	}
	return nil
}

// WriteJSON emits indented machine-readable JSON.
func WriteJSON(w io.Writer, rep model.ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteSARIF emits SARIF 2.1.0 compatible with GitHub Code Scanning.
func WriteSARIF(w io.Writer, rep model.ScanReport) error {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string       `json:"id"`
		Name             string       `json:"name"`
		ShortDescription sarifMessage `json:"shortDescription"`
		Help             sarifMessage `json:"help"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMessage    `json:"message"`
		Locations []sarifLocation `json:"locations"`
	}

	ruleMap := make(map[string]sarifRule)
	var results []sarifResult

	for _, art := range rep.Artifacts {
		uri := filepath.ToSlash(art.Path)
		for _, f := range art.Findings {
			if _, exists := ruleMap[f.RuleID]; !exists {
				ruleMap[f.RuleID] = sarifRule{
					ID:               f.RuleID,
					Name:             string(f.Category),
					ShortDescription: sarifMessage{Text: f.Title},
					Help:             sarifMessage{Text: f.Recommendation},
				}
			}
			msg := f.Title
			if f.Evidence != "" {
				msg = fmt.Sprintf("%s — %s (%s)", f.Title, f.Evidence, f.Location)
			}
			results = append(results, sarifResult{
				RuleID:  f.RuleID,
				Level:   sarifLevel(f.Severity),
				Message: sarifMessage{Text: msg},
				Locations: []sarifLocation{
					{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}},
				},
			})
		}
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	if results == nil {
		results = []sarifResult{}
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           rep.ToolName,
						"version":        rep.ToolVersion,
						"informationUri": "https://github.com/itskirbover/modelwarden",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
