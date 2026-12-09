package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/itskirbover/modelwarden/internal/model"
)

func sampleReport() model.ScanReport {
	return model.ScanReport{
		ToolName:    "modelwarden",
		ToolVersion: "0.1.0",
		GeneratedAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		Artifacts: []model.ArtifactResult{
			{
				Path:      "malicious.pt",
				Format:    model.FormatPyTorch,
				SizeBytes: 512,
				SHA256:    "abcdef1234567890",
				Findings: []model.Finding{
					{
						RuleID:         "MW-PKL-001",
						Title:          "Dangerous OS/Execution Module Import (os.system)",
						Severity:       model.SeverityCritical,
						Category:       model.CategoryDeserializationRCE,
						CWE:            "CWE-502",
						Location:       "malicious.pt!archive/data.pkl@offset:2",
						Evidence:       "GLOBAL os.system",
						Recommendation: "Quarantine this artifact.",
					},
				},
				Risk: model.RiskSummary{Score: 65, Rating: "HIGH"},
			},
		},
		Summary: model.ReportSummary{
			TotalArtifacts: 1,
			TotalFindings:  1,
			HighestRisk:    65,
			BySeverity:     map[string]int{"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
		},
	}
}

func TestAllReporters(t *testing.T) {
	rep := sampleReport()

	var term bytes.Buffer
	if err := WriteTerminal(&term, rep); err != nil {
		t.Fatalf("WriteTerminal error: %v", err)
	}
	if !strings.Contains(term.String(), "MW-PKL-001") {
		t.Errorf("terminal output missing rule ID: %s", term.String())
	}

	var js bytes.Buffer
	if err := WriteJSON(&js, rep); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	var decoded model.ScanReport
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Summary.TotalFindings != 1 {
		t.Errorf("expected 1 finding in JSON, got %d", decoded.Summary.TotalFindings)
	}

	var sarif bytes.Buffer
	if err := WriteSARIF(&sarif, rep); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", sarifDoc["version"])
	}

	var html bytes.Buffer
	if err := WriteHTML(&html, rep); err != nil {
		t.Fatalf("WriteHTML error: %v", err)
	}
	if !strings.Contains(html.String(), "<!DOCTYPE html>") || !strings.Contains(html.String(), "MW-PKL-001") {
		t.Errorf("HTML output missing expected doctype or finding")
	}
}
