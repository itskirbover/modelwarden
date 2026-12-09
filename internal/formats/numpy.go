package formats

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
	"github.com/itskirbover/modelwarden/internal/pickle"
)

var (
	npyDescrRe = regexp.MustCompile(`'descr'\s*:\s*'([^']+)'`)
	npyShapeRe = regexp.MustCompile(`'shape'\s*:\s*\(([^)]*)\)`)
)

// ParseNumPyNPY inspects a single NumPy .npy binary array file (v1/v2/v3).
// If the array dtype is Python object ('|O', '<O', '>O'), its payload is a Pickle
// stream which is statically disassembled and scanned for RCE gadgets.
func ParseNumPyNPY(path string, data []byte) ParsedArtifact {
	out := ParsedArtifact{
		Format:   model.FormatNumPyNPY,
		Metadata: make(map[string]string),
	}
	parseNPYInto(path, "array", data, &out)
	return out
}

// ParseNumPyNPZ inspects a NumPy .npz ZIP archive containing multiple .npy arrays.
func ParseNumPyNPZ(path string, data []byte) ParsedArtifact {
	out := ParsedArtifact{
		Format:   model.FormatNumPyNPZ,
		Metadata: make(map[string]string),
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-NPY-001",
			Title:          "Corrupted NumPy .npz Archive",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       err.Error(),
			Description:    "File could not be opened as a valid .npz ZIP archive.",
			Recommendation: "Verify archive integrity before loading.",
		})
		return out
	}

	out.Metadata["npz_entries"] = fmt.Sprintf("%d", len(zr.File))
	for _, f := range zr.File {
		entryLoc := fmt.Sprintf("%s!%s", path, f.Name)
		if isUnsafeArchivePath(f.Name) {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-NPY-002",
				Title:          "ZIP-Slip Path Traversal Entry in .npz Archive",
				Severity:       model.SeverityCritical,
				Category:       model.CategoryArchiveTampering,
				CWE:            "CWE-22",
				Location:       entryLoc,
				Evidence:       fmt.Sprintf("entry=%q", f.Name),
				Description:    "NPZ archive contains a path traversal or absolute entry name.",
				Recommendation: "Reject untrusted .npz archives with unsafe member paths.",
			})
			continue
		}

		if strings.HasSuffix(strings.ToLower(f.Name), ".npy") {
			raw, err := readZipEntryBounded(f, maxPickleEntryBytes)
			if err != nil {
				out.Findings = append(out.Findings, model.Finding{
					RuleID:         "MW-NPY-001",
					Title:          "Failed to Read .npy Member Inside .npz",
					Severity:       model.SeverityMedium,
					Category:       model.CategoryFormatIntegrity,
					CWE:            "CWE-20",
					Location:       entryLoc,
					Evidence:       err.Error(),
					Description:    "Could not safely read the .npy entry within size caps.",
					Recommendation: "Verify archive integrity.",
				})
				continue
			}
			arrayName := strings.TrimSuffix(f.Name, ".npy")
			parseNPYInto(entryLoc, arrayName, raw, &out)
		}
	}

	return out
}

func parseNPYInto(loc, tensorName string, data []byte, out *ParsedArtifact) {
	if len(data) < 10 || !bytes.Equal(data[:6], []byte{0x93, 'N', 'U', 'M', 'P', 'Y'}) {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-NPY-001",
			Title:          "Invalid or Truncated NumPy .npy Header",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       loc,
			Evidence:       fmt.Sprintf("size=%d", len(data)),
			Description:    "File does not begin with a valid \\x93NUMPY header.",
			Recommendation: "Verify file format and integrity.",
		})
		return
	}

	major := data[6]
	minor := data[7]
	var headerLen int
	var headerStart int

	switch major {
	case 1:
		headerLen = int(binary.LittleEndian.Uint16(data[8:10]))
		headerStart = 10
	case 2, 3:
		if len(data) < 12 {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-NPY-001",
				Title:          "Truncated NumPy v2/v3 Header",
				Severity:       model.SeverityMedium,
				Category:       model.CategoryFormatIntegrity,
				CWE:            "CWE-20",
				Location:       loc,
				Description:    "NumPy v2/v3 header length field is truncated.",
				Recommendation: "Reject malformed .npy artifacts.",
			})
			return
		}
		headerLen = int(binary.LittleEndian.Uint32(data[8:12]))
		headerStart = 12
	default:
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-NPY-001",
			Title:          fmt.Sprintf("Unsupported NumPy Format Version (%d.%d)", major, minor),
			Severity:       model.SeverityLow,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       loc,
			Description:    "Unexpected .npy format version.",
			Recommendation: "Verify compatibility with your NumPy version.",
		})
		return
	}

	if headerLen < 0 || headerStart+headerLen > len(data) {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-NPY-001",
			Title:          "NumPy Header Length Exceeds File Size",
			Severity:       model.SeverityHigh,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-125",
			Location:       loc,
			Evidence:       fmt.Sprintf("header_len=%d available=%d", headerLen, len(data)-headerStart),
			Description:    "Declared NumPy header length extends beyond the buffer.",
			Recommendation: "Reject truncated or tampered .npy files.",
		})
		return
	}

	headerText := strings.TrimSpace(string(data[headerStart : headerStart+headerLen]))
	payload := data[headerStart+headerLen:]

	descr := ""
	if m := npyDescrRe.FindStringSubmatch(headerText); len(m) == 2 {
		descr = m[1]
	}
	shape := parseNPYShape(headerText)
	out.Metadata[tensorName+".dtype"] = descr

	// Object-dtype NumPy arrays store an embedded Python Pickle stream!
	if strings.HasSuffix(descr, "O") {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-NPY-003",
			Title:          fmt.Sprintf("NumPy Object-DType Array Embeds Pickle Stream (%s)", tensorName),
			Severity:       model.SeverityHigh,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("descr=%q shape=%v", descr, shape),
			Description:    "NumPy arrays with dtype=object ('|O') serialize elements using Python Pickle. Calling np.load(..., allow_pickle=True) executes embedded pickle bytecode.",
			Recommendation: "Avoid allow_pickle=True and re-save numeric tensors with explicit primitive dtypes (float32, int64) or Safetensors.",
		})
		if len(payload) > 0 {
			pklRes := pickle.Analyze(payload, loc+"#pickle")
			out.Findings = append(out.Findings, pklRes.Findings...)
		}
		return
	}

	// Extract numeric floating-point arrays for statistical weight inspection.
	switch descr {
	case "<f4", "=f4":
		out.Tensors = append(out.Tensors, RawTensor{Name: tensorName, DType: "F32", Shape: shape, Data: payload})
	case "<f8", "=f8":
		out.Tensors = append(out.Tensors, RawTensor{Name: tensorName, DType: "F64", Shape: shape, Data: payload})
	case "<f2", "=f2":
		out.Tensors = append(out.Tensors, RawTensor{Name: tensorName, DType: "F16", Shape: shape, Data: payload})
	}
}

func parseNPYShape(header string) []int64 {
	m := npyShapeRe.FindStringSubmatch(header)
	if len(m) != 2 {
		return nil
	}
	var dims []int64
	for _, part := range strings.Split(m[1], ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if v, err := strconv.ParseInt(p, 10, 64); err == nil {
			dims = append(dims, v)
		}
	}
	return dims
}
