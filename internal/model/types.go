package model

import "time"

// Severity represents the security impact of a detected finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank maps severity to a comparable integer for sorting and --fail-on checks.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Category classifies the type of ML artifact security issue.
type Category string

const (
	CategoryDeserializationRCE Category = "DESERIALIZATION_RCE"
	CategoryTemplateInjection  Category = "TEMPLATE_INJECTION"
	CategoryArchiveTampering   Category = "ARCHIVE_TAMPERING"
	CategoryFormatIntegrity    Category = "FORMAT_INTEGRITY"
	CategoryMetadataSecret     Category = "METADATA_SECRET"
	CategoryWeightAnomaly      Category = "WEIGHT_ANOMALY"
)

// Format identifies the ML model or array serialization format.
type Format string

const (
	FormatPickle      Format = "pickle"
	FormatPyTorch     Format = "pytorch"
	FormatSafetensors Format = "safetensors"
	FormatGGUF        Format = "gguf"
	FormatNumPyNPY    Format = "npy"
	FormatNumPyNPZ    Format = "npz"
	FormatUnknown     Format = "unknown"
)

// Finding is a single actionable security or integrity issue discovered in an artifact.
type Finding struct {
	RuleID         string   `json:"rule_id"`
	Title          string   `json:"title"`
	Severity       Severity `json:"severity"`
	Category       Category `json:"category"`
	CWE            string   `json:"cwe,omitempty"`
	Location       string   `json:"location"`
	Evidence       string   `json:"evidence,omitempty"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
}

// TensorStats holds descriptive statistics computed over a sampled floating-point tensor.
type TensorStats struct {
	Name          string  `json:"name"`
	DType         string  `json:"dtype"`
	Shape         []int64 `json:"shape"`
	TotalElements int64   `json:"total_elements"`
	SampledCount  int     `json:"sampled_count"`
	Mean          float64 `json:"mean"`
	StdDev        float64 `json:"std_dev"`
	Min           float64 `json:"min"`
	Max           float64 `json:"max"`
	L2Norm        float64 `json:"l2_norm"`
	MaxAbsZScore  float64 `json:"max_abs_z_score"`
	Kurtosis      float64 `json:"kurtosis"`
	ZeroFraction  float64 `json:"zero_fraction"`
	NaNCount      int     `json:"nan_count"`
	InfCount      int     `json:"inf_count"`
}

// ScoreContribution explains how an individual rule or finding contributed to the risk score.
type ScoreContribution struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Points   int      `json:"points"`
	Reason   string   `json:"reason"`
}

// RiskSummary aggregates the explainable 0-100 risk score for a scanned artifact.
type RiskSummary struct {
	Score         int                 `json:"score"`
	Rating        string              `json:"rating"`
	Contributions []ScoreContribution `json:"contributions,omitempty"`
}

// ArtifactResult is the complete scan outcome for one ML artifact file.
type ArtifactResult struct {
	Path        string            `json:"path"`
	Format      Format            `json:"format"`
	SizeBytes   int64             `json:"size_bytes"`
	SHA256      string            `json:"sha256"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Tensors     []TensorStats     `json:"tensors,omitempty"`
	Findings    []Finding         `json:"findings"`
	Risk        RiskSummary       `json:"risk"`
	ScanError   string            `json:"scan_error,omitempty"`
}

// ScanReport is the top-level report across all scanned files.
type ScanReport struct {
	ToolName    string           `json:"tool_name"`
	ToolVersion string           `json:"tool_version"`
	GeneratedAt time.Time        `json:"generated_at"`
	Artifacts   []ArtifactResult `json:"artifacts"`
	Summary     ReportSummary    `json:"summary"`
}

// ReportSummary provides aggregate counts across all scanned artifacts.
type ReportSummary struct {
	TotalArtifacts int            `json:"total_artifacts"`
	TotalFindings  int            `json:"total_findings"`
	HighestRisk    int            `json:"highest_risk"`
	BySeverity     map[string]int `json:"by_severity"`
}
