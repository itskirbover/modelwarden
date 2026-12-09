package formats

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
)

// RawTensor carries raw little-endian tensor bytes extracted by a format parser
// for downstream statistical weight analysis.
type RawTensor struct {
	Name  string
	DType string // "F32", "F64", "F16", "BF16", etc.
	Shape []int64
	Data  []byte
}

// ParsedArtifact holds the findings, metadata, and extracted numeric tensors
// produced by any format parser.
type ParsedArtifact struct {
	Format   model.Format
	Metadata map[string]string
	Tensors  []RawTensor
	Findings []model.Finding
}

// DetectFormat determines the ML artifact format using magic bytes first,
// falling back to file extension when magic headers are ambiguous.
func DetectFormat(path string, data []byte) model.Format {
	ext := strings.ToLower(filepath.Ext(path))

	// GGUF magic: "GGUF"
	if len(data) >= 4 && string(data[:4]) == "GGUF" {
		return model.FormatGGUF
	}

	// NumPy .npy magic: \x93NUMPY
	if len(data) >= 6 && bytes.Equal(data[:6], []byte{0x93, 'N', 'U', 'M', 'P', 'Y'}) {
		return model.FormatNumPyNPY
	}

	// ZIP archive magic: PK\x03\x04 (PyTorch .pt/.pth/.bin/.ckpt or NumPy .npz)
	if len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) {
		if ext == ".npz" {
			return model.FormatNumPyNPZ
		}
		return model.FormatPyTorch
	}

	// Pickle Protocol 2-5 magic: 0x80 <proto 2..5>
	if len(data) >= 2 && data[0] == 0x80 && data[1] >= 2 && data[1] <= 5 {
		return model.FormatPickle
	}

	// Safetensors: 8-byte little-endian header length followed by '{'
	if len(data) >= 10 {
		headerLen := binary.LittleEndian.Uint64(data[:8])
		if headerLen >= 2 && headerLen < uint64(len(data)) && data[8] == '{' {
			return model.FormatSafetensors
		}
	}

	// Extension fallback
	switch ext {
	case ".safetensors":
		return model.FormatSafetensors
	case ".gguf":
		return model.FormatGGUF
	case ".pt", ".pth", ".ckpt", ".bin":
		if len(data) > 0 && (data[0] == 0x80 || data[0] == 'c' || data[0] == '(' || data[0] == '}') {
			return model.FormatPickle
		}
		return model.FormatPyTorch
	case ".pkl", ".pickle", ".joblib", ".dill":
		return model.FormatPickle
	case ".npy":
		return model.FormatNumPyNPY
	case ".npz":
		return model.FormatNumPyNPZ
	default:
		return model.FormatUnknown
	}
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var metadataSecretPatterns = []secretPattern{
	{name: "OpenAI / LLM API Key", re: regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`)},
	{name: "Hugging Face Access Token", re: regexp.MustCompile(`hf_[A-Za-z0-9]{20,}`)},
	{name: "AWS Access Key ID", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{name: "GitHub Personal Access Token", re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)},
	{name: "Private Key PEM Block", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{name: "Bearer / Generic Secret Assignment", re: regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?token|password|bearer)\s*[:=]\s*["']?[A-Za-z0-9_\-\.]{12,}`)},
}

// ScanMetadataSecrets checks key-value metadata strings for leaked credentials or tokens.
func ScanMetadataSecrets(meta map[string]string, locationPrefix string) []model.Finding {
	var findings []model.Finding
	for k, v := range meta {
		for _, pat := range metadataSecretPatterns {
			if m := pat.re.FindString(v); m != "" {
				redacted := m
				if len(redacted) > 10 {
					redacted = redacted[:6] + "..." + redacted[len(redacted)-4:]
				}
				findings = append(findings, model.Finding{
					RuleID:         "MW-META-001",
					Title:          fmt.Sprintf("Potential Secret Leaked in Model Metadata (%s)", pat.name),
					Severity:       model.SeverityHigh,
					Category:       model.CategoryMetadataSecret,
					CWE:            "CWE-798",
					Location:       fmt.Sprintf("%s#metadata[%s]", locationPrefix, k),
					Evidence:       fmt.Sprintf("key=%q match=%q", k, redacted),
					Description:    fmt.Sprintf("Model metadata key %q contains a string matching %s. Training pipelines occasionally embed environment credentials into checkpoint metadata.", k, pat.name),
					Recommendation: "Rotate the exposed credential immediately and scrub sensitive training environment metadata before publishing models.",
				})
				break
			}
		}
	}
	return findings
}
