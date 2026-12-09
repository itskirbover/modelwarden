package formats

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
)

// GGUF value type identifiers per the GGUF v2/v3 specification.
const (
	ggufTypeUint8   uint32 = 0
	ggufTypeInt8    uint32 = 1
	ggufTypeUint16  uint32 = 2
	ggufTypeInt16   uint32 = 3
	ggufTypeUint32  uint32 = 4
	ggufTypeInt32   uint32 = 5
	ggufTypeFloat32 uint32 = 6
	ggufTypeBool    uint32 = 7
	ggufTypeString  uint32 = 8
	ggufTypeArray   uint32 = 9
	ggufTypeUint64  uint32 = 10
	ggufTypeInt64   uint32 = 11
	ggufTypeFloat64 uint32 = 12
)

const (
	maxGGUFKVCount    = 100_000
	maxGGUFStringSize = 8 * 1024 * 1024 // 8 MiB
	maxGGUFArrayLen   = 1_000_000
	maxGGUFArrayDepth = 16
)

var jinjaSSTIPatterns = []*regexp.Regexp{
	regexp.MustCompile(`__class__`),
	regexp.MustCompile(`__mro__`),
	regexp.MustCompile(`__subclasses__`),
	regexp.MustCompile(`__globals__`),
	regexp.MustCompile(`__builtins__`),
	regexp.MustCompile(`__import__`),
	regexp.MustCompile(`\b(?:cycler|joiner|namespace|lipsum)\s*\.\s*__init__`),
	regexp.MustCompile(`\bos\s*\.\s*(?:system|popen|exec)`),
	regexp.MustCompile(`\bsubprocess\s*\.\s*(?:Popen|run|call|check_output)`),
	regexp.MustCompile(`\b(?:eval|exec|compile)\s*\(`),
}

// ParseGGUF parses a GGUF v2/v3 quantized LLM model header and metadata key-value pairs,
// checking for Jinja2 Server-Side Template Injection (SSTI) in tokenizer.chat_template,
// metadata credential leaks, and header integer/DoS anomalies.
func ParseGGUF(path string, data []byte) ParsedArtifact {
	out := ParsedArtifact{
		Format:   model.FormatGGUF,
		Metadata: make(map[string]string),
	}

	if len(data) < 24 || string(data[:4]) != "GGUF" {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-GGUF-001",
			Title:          "Invalid or Truncated GGUF Header",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       fmt.Sprintf("size=%d", len(data)),
			Description:    "GGUF files must begin with the 4-byte 'GGUF' magic followed by version, tensor_count, and metadata_kv_count.",
			Recommendation: "Verify file integrity before loading with llama.cpp or Ollama.",
		})
		return out
	}

	version := binary.LittleEndian.Uint32(data[4:8])
	tensorCount := binary.LittleEndian.Uint64(data[8:16])
	kvCount := binary.LittleEndian.Uint64(data[16:24])

	out.Metadata["gguf_version"] = fmt.Sprintf("%d", version)
	out.Metadata["tensor_count"] = fmt.Sprintf("%d", tensorCount)
	out.Metadata["metadata_kv_count"] = fmt.Sprintf("%d", kvCount)

	if version < 2 || version > 3 {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-GGUF-002",
			Title:          fmt.Sprintf("Unsupported or Unusual GGUF Version (%d)", version),
			Severity:       model.SeverityLow,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       fmt.Sprintf("version=%d", version),
			Description:    "Standard GGUF models use version 2 or 3. Unexpected version fields can indicate corruption or parser-confusion attempts.",
			Recommendation: "Confirm compatibility with your target inference runtime.",
		})
	}

	if kvCount > maxGGUFKVCount {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-GGUF-003",
			Title:          "Excessive GGUF Metadata KV Count (Potential DoS)",
			Severity:       model.SeverityHigh,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-770",
			Location:       path,
			Evidence:       fmt.Sprintf("kv_count=%d (limit=%d)", kvCount, maxGGUFKVCount),
			Description:    "The GGUF header declares an unusually large metadata count that may trigger excessive allocation or parser hangs.",
			Recommendation: "Reject untrusted GGUF files with abnormal header counts.",
		})
		return out
	}

	pos := 24
	n := len(data)

	readU32 := func() (uint32, bool) {
		if pos+4 > n {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(data[pos : pos+4])
		pos += 4
		return v, true
	}
	readU64 := func() (uint64, bool) {
		if pos+8 > n {
			return 0, false
		}
		v := binary.LittleEndian.Uint64(data[pos : pos+8])
		pos += 8
		return v, true
	}
	readString := func() (string, bool) {
		slen, ok := readU64()
		if !ok || slen > maxGGUFStringSize || slen > uint64(n-pos) {
			return "", false
		}
		s := string(data[pos : pos+int(slen)])
		pos += int(slen)
		return s, true
	}

	var skipValue func(vtype uint32, depth int) (string, bool)
	skipValue = func(vtype uint32, depth int) (string, bool) {
		if depth > maxGGUFArrayDepth {
			return "", false
		}
		switch vtype {
		case ggufTypeUint8, ggufTypeInt8, ggufTypeBool:
			if pos+1 > n {
				return "", false
			}
			b := data[pos]
			pos++
			return fmt.Sprintf("%d", b), true
		case ggufTypeUint16, ggufTypeInt16:
			if pos+2 > n {
				return "", false
			}
			pos += 2
			return "", true
		case ggufTypeUint32, ggufTypeInt32, ggufTypeFloat32:
			if pos+4 > n {
				return "", false
			}
			v := binary.LittleEndian.Uint32(data[pos : pos+4])
			pos += 4
			return fmt.Sprintf("%d", v), true
		case ggufTypeUint64, ggufTypeInt64, ggufTypeFloat64:
			if pos+8 > n {
				return "", false
			}
			pos += 8
			return "", true
		case ggufTypeString:
			return readString()
		case ggufTypeArray:
			elemType, ok1 := readU32()
			count, ok2 := readU64()
			if !ok1 || !ok2 || count > maxGGUFArrayLen {
				return "", false
			}
			for i := uint64(0); i < count; i++ {
				if _, ok := skipValue(elemType, depth+1); !ok {
					return "", false
				}
			}
			return fmt.Sprintf("[array:%d]", count), true
		default:
			return "", false
		}
	}

	stringMeta := make(map[string]string)
	for i := uint64(0); i < kvCount; i++ {
		key, ok := readString()
		if !ok {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-GGUF-001",
				Title:          "Truncated GGUF Metadata Key-Value Table",
				Severity:       model.SeverityMedium,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-20",
				Location:       fmt.Sprintf("%s@offset:%d", path, pos),
				Evidence:       fmt.Sprintf("stopped at kv index %d of %d", i, kvCount),
				Description:    "GGUF metadata section ended prematurely while decoding key-value pairs.",
				Recommendation: "Verify file completeness before using this model.",
			})
			break
		}
		vtype, ok := readU32()
		if !ok {
			break
		}
		val, ok := skipValue(vtype, 0)
		if !ok {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-GGUF-001",
				Title:          fmt.Sprintf("Malformed GGUF Metadata Value (%s)", key),
				Severity:       model.SeverityMedium,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-20",
				Location:       fmt.Sprintf("%s#%s", path, key),
				Evidence:       fmt.Sprintf("type=%d offset=%d", vtype, pos),
				Description:    "Failed to decode GGUF metadata value within file bounds.",
				Recommendation: "Reject corrupted or crafted GGUF files.",
			})
			break
		}

		if vtype == ggufTypeString {
			stringMeta[key] = val
			if len(val) <= 256 {
				out.Metadata[key] = val
			} else {
				out.Metadata[key] = val[:256] + "..."
			}
			// Check Jinja2 SSTI in chat templates or any template-bearing metadata string
			if strings.Contains(strings.ToLower(key), "template") || strings.Contains(val, "{{") || strings.Contains(val, "{%") {
				if matches := detectJinjaSSTI(val); len(matches) > 0 {
					out.Findings = append(out.Findings, model.Finding{
						RuleID:         "MW-GGUF-004",
						Title:          fmt.Sprintf("Jinja2 Template Injection (SSTI) Payload in GGUF Metadata (%s)", key),
						Severity:       model.SeverityCritical,
						Category:       model.CategoryTemplateInjection,
						CWE:            "CWE-1336",
						Location:       fmt.Sprintf("%s#%s", path, key),
						Evidence:       fmt.Sprintf("matched=%s preview=%q", strings.Join(matches, ", "), truncateStr(val, 160)),
						Description:    "GGUF metadata (such as tokenizer.chat_template) contains Python object-traversal or execution expressions characteristic of Jinja2 SSTI (e.g., CVE-2024-34359). Loading this model in a vulnerable Jinja2 runtime can achieve remote code execution.",
						Recommendation: "Strip or replace tokenizer.chat_template with a verified template, and ensure inference engines use a sandboxed Jinja2 environment.",
					})
				}
			}
		}
	}

	out.Findings = append(out.Findings, ScanMetadataSecrets(stringMeta, path)...)
	return out
}

func detectJinjaSSTI(s string) []string {
	var hits []string
	for _, re := range jinjaSSTIPatterns {
		if m := re.FindString(s); m != "" {
			hits = append(hits, m)
		}
	}
	return hits
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
