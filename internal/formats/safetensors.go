package formats

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"unicode/utf8"

	"github.com/itskirbover/modelwarden/internal/model"
)

const maxSafetensorsHeaderBytes = 100 * 1024 * 1024 // 100 MiB spec limit

type safetensorsEntry struct {
	DType       string   `json:"dtype"`
	Shape       []int64  `json:"shape"`
	DataOffsets [2]int64 `json:"data_offsets"`
}

type byteSpan struct {
	name  string
	start int64
	end   int64
}

// ParseSafetensors validates the binary Safetensors header, checks offset bounds and
// overlapping tensor ranges, scans __metadata__ for leaked secrets, and extracts
// raw tensor bytes for statistical anomaly analysis.
func ParseSafetensors(path string, data []byte) ParsedArtifact {
	out := ParsedArtifact{
		Format:   model.FormatSafetensors,
		Metadata: make(map[string]string),
	}

	if len(data) < 8 {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-ST-001",
			Title:          "Truncated Safetensors File Header",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       fmt.Sprintf("file_size=%d (< 8 bytes)", len(data)),
			Description:    "Safetensors files must begin with an 8-byte little-endian unsigned integer specifying the JSON header length.",
			Recommendation: "Verify file integrity and re-download from a trusted source.",
		})
		return out
	}

	headerLen := binary.LittleEndian.Uint64(data[:8])
	if headerLen > maxSafetensorsHeaderBytes {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-ST-002",
			Title:          "Excessive Safetensors Header Length (Potential Header DoS)",
			Severity:       model.SeverityHigh,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-770",
			Location:       path,
			Evidence:       fmt.Sprintf("header_len=%d bytes (limit=%d)", headerLen, maxSafetensorsHeaderBytes),
			Description:    "The declared JSON header length exceeds the 100 MiB Safetensors safety limit, which can trigger memory exhaustion in naive loaders.",
			Recommendation: "Reject Safetensors files with oversized JSON headers.",
		})
		return out
	}

	if uint64(len(data))-8 < headerLen {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-ST-001",
			Title:          "Safetensors Header Length Exceeds File Size",
			Severity:       model.SeverityHigh,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-125",
			Location:       path,
			Evidence:       fmt.Sprintf("declared_header=%d available=%d", headerLen, len(data)-8),
			Description:    "The header length prefix points past the end of the file.",
			Recommendation: "Do not load truncated or tampered Safetensors checkpoints.",
		})
		return out
	}

	headerBytes := data[8 : 8+headerLen]
	payload := data[8+headerLen:]
	payloadLen := int64(len(payload))

	if !utf8.Valid(headerBytes) {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-ST-003",
			Title:          "Non-UTF8 Bytes in Safetensors JSON Header",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       fmt.Sprintf("header_len=%d", headerLen),
			Description:    "The Safetensors specification requires the JSON header to be valid UTF-8.",
			Recommendation: "Reject Safetensors files containing invalid UTF-8 header encodings.",
		})
		return out
	}

	var rawHeader map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-ST-003",
			Title:          "Invalid JSON in Safetensors Header",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       err.Error(),
			Description:    "Could not parse the Safetensors JSON tensor table.",
			Recommendation: "Reject malformed Safetensors artifacts.",
		})
		return out
	}

	var spans []byteSpan
	tensorCount := 0

	keys := make([]string, 0, len(rawHeader))
	for k := range rawHeader {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, name := range keys {
		rawVal := rawHeader[name]
		if name == "__metadata__" {
			var meta map[string]string
			if err := json.Unmarshal(rawVal, &meta); err == nil {
				for mk, mv := range meta {
					out.Metadata[mk] = mv
				}
				out.Findings = append(out.Findings, ScanMetadataSecrets(meta, path)...)
			}
			continue
		}

		var entry safetensorsEntry
		if err := json.Unmarshal(rawVal, &entry); err != nil {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-ST-003",
				Title:          fmt.Sprintf("Malformed Tensor Entry %q", name),
				Severity:       model.SeverityMedium,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-20",
				Location:       fmt.Sprintf("%s#%s", path, name),
				Evidence:       err.Error(),
				Description:    "Tensor header entry could not be decoded into dtype, shape, and data_offsets.",
				Recommendation: "Reject malformed Safetensors artifacts.",
			})
			continue
		}

		tensorCount++
		start, end := entry.DataOffsets[0], entry.DataOffsets[1]
		if start < 0 || end < start || end > payloadLen {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-ST-004",
				Title:          fmt.Sprintf("Out-of-Bounds Tensor Data Offsets (%s)", name),
				Severity:       model.SeverityHigh,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-125",
				Location:       fmt.Sprintf("%s#%s", path, name),
				Evidence:       fmt.Sprintf("offsets=[%d, %d] payload_len=%d", start, end, payloadLen),
				Description:    "Tensor byte offsets fall outside the raw payload buffer or are inverted.",
				Recommendation: "Reject tampered Safetensors files with invalid tensor spans.",
			})
			continue
		}

		expectedBytes, ok := expectedTensorByteSize(entry.DType, entry.Shape)
		if ok && expectedBytes != (end-start) {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-ST-005",
				Title:          fmt.Sprintf("Tensor Shape/Byte-Length Mismatch (%s)", name),
				Severity:       model.SeverityHigh,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-131",
				Location:       fmt.Sprintf("%s#%s", path, name),
				Evidence:       fmt.Sprintf("dtype=%s shape=%v expected=%d bytes actual=%d bytes", entry.DType, entry.Shape, expectedBytes, end-start),
				Description:    "The declared dtype and shape do not match the byte range length in data_offsets.",
				Recommendation: "Reject Safetensors files whose tensor geometry contradicts their byte spans.",
			})
		}

		spans = append(spans, byteSpan{name: name, start: start, end: end})
		out.Tensors = append(out.Tensors, RawTensor{
			Name:  name,
			DType: entry.DType,
			Shape: entry.Shape,
			Data:  payload[start:end],
		})
	}

	// Check for overlapping tensor spans (aliasing / hidden smuggling tampering)
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end < spans[j].end
		}
		return spans[i].start < spans[j].start
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-ST-006",
				Title:          "Overlapping Tensor Byte Ranges Detected",
				Severity:       model.SeverityHigh,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-119",
				Location:       fmt.Sprintf("%s#%s", path, spans[i].name),
				Evidence:       fmt.Sprintf("%s[%d..%d] overlaps %s[%d..%d]", spans[i-1].name, spans[i-1].start, spans[i-1].end, spans[i].name, spans[i].start, spans[i].end),
				Description:    "Two tensors reference overlapping regions of the Safetensors buffer, violating the Safetensors specification and potentially indicating weight aliasing or tampering.",
				Recommendation: "Reject Safetensors checkpoints with overlapping tensor ranges.",
			})
		}
	}

	// Check for unreferenced trailing bytes beyond the last tensor (hidden payload / polyglot smuggling)
	if len(spans) > 0 {
		maxEnd := int64(0)
		for _, sp := range spans {
			if sp.end > maxEnd {
				maxEnd = sp.end
			}
		}
		if payloadLen > maxEnd {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-ST-007",
				Title:          "Unreferenced Trailing Payload Bytes in Safetensors File",
				Severity:       model.SeverityMedium,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-506",
				Location:       path,
				Evidence:       fmt.Sprintf("max_tensor_end=%d payload_len=%d trailing=%d bytes", maxEnd, payloadLen, payloadLen-maxEnd),
				Description:    "Extra bytes exist after the highest declared tensor offset. The Safetensors spec disallows unindexed trailing data, which can hide smuggled payloads or polyglot archives.",
				Recommendation: "Inspect trailing bytes and re-export the checkpoint cleanly.",
			})
		}
	}

	out.Metadata["tensor_count"] = fmt.Sprintf("%d", tensorCount)
	out.Metadata["header_bytes"] = fmt.Sprintf("%d", headerLen)
	return out
}

func expectedTensorByteSize(dtype string, shape []int64) (int64, bool) {
	var elemSize int64
	switch dtype {
	case "BOOL", "U8", "I8", "F8_E5M2", "F8_E4M3":
		elemSize = 1
	case "I16", "U16", "F16", "BF16":
		elemSize = 2
	case "I32", "U32", "F32":
		elemSize = 4
	case "I64", "U64", "F64":
		elemSize = 8
	default:
		return 0, false
	}

	total := int64(1)
	for _, d := range shape {
		if d < 0 {
			return 0, false
		}
		if d > 0 && total > (1<<62)/d {
			return 0, false
		}
		total *= d
	}
	return total * elemSize, true
}
