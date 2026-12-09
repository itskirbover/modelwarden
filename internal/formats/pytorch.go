package formats

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
	"github.com/itskirbover/modelwarden/internal/pickle"
)

const (
	maxPickleEntryBytes = 64 * 1024 * 1024 // 64 MiB cap per pickle member
	maxZipRatio         = 100              // Compression ratio warning threshold
)

// ParsePyTorch inspects a PyTorch ZIP checkpoint (.pt/.pth/.bin/.ckpt), checking for
// ZIP-slip traversal, decompression bombs, suspicious embedded scripts, and scanning
// every embedded Pickle stream (data.pkl / *.pkl).
func ParsePyTorch(path string, data []byte) ParsedArtifact {
	out := ParsedArtifact{
		Format:   model.FormatPyTorch,
		Metadata: make(map[string]string),
	}

	// Legacy PyTorch checkpoints are raw pickle streams without a ZIP wrapper.
	if len(data) < 4 || !bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) {
		out.Format = model.FormatPickle
		res := pickle.Analyze(data, path)
		out.Findings = append(out.Findings, res.Findings...)
		out.Metadata["pickle_protocol"] = fmt.Sprintf("%d", res.Disassembly.Protocol)
		out.Metadata["pickle_instructions"] = fmt.Sprintf("%d", len(res.Disassembly.Instructions))
		return out
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		out.Findings = append(out.Findings, model.Finding{
			RuleID:         "MW-PT-001",
			Title:          "Corrupted PyTorch ZIP Archive",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       path,
			Evidence:       err.Error(),
			Description:    "The file starts with a ZIP signature but could not be parsed as a valid PyTorch ZIP archive.",
			Recommendation: "Verify file integrity and reject corrupted or polyglot model archives.",
		})
		return out
	}

	out.Metadata["zip_entries"] = fmt.Sprintf("%d", len(zr.File))
	pickleCount := 0

	for _, f := range zr.File {
		entryLoc := fmt.Sprintf("%s!%s", path, f.Name)

		// 1. ZIP-slip / path traversal check
		if isUnsafeArchivePath(f.Name) {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-PT-002",
				Title:          "ZIP-Slip Path Traversal Entry in PyTorch Archive",
				Severity:       model.SeverityCritical,
				Category:       model.CategoryArchiveTampering,
				CWE:            "CWE-22",
				Location:       entryLoc,
				Evidence:       fmt.Sprintf("entry=%q", f.Name),
				Description:    "Archive entry contains directory traversal segments ('..') or an absolute path, which can overwrite arbitrary files if extracted naively.",
				Recommendation: "Reject this archive and never extract untrusted model ZIP files without strict path sanitization.",
			})
		}

		// 2. Compression bomb / ratio check
		if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > maxZipRatio && f.UncompressedSize64 > 10*1024*1024 {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-PT-003",
				Title:          "Potential Decompression Bomb in PyTorch Archive",
				Severity:       model.SeverityHigh,
				Category:       model.CategoryArchiveTampering,
				CWE:            "CWE-409",
				Location:       entryLoc,
				Evidence:       fmt.Sprintf("compressed=%d uncompressed=%d ratio=%dx", f.CompressedSize64, f.UncompressedSize64, f.UncompressedSize64/f.CompressedSize64),
				Description:    "An archive member expands by more than 100x to over 10 MiB, which can exhaust host memory or disk during model loading.",
				Recommendation: "Do not load this checkpoint without enforcing strict decompression limits.",
			})
		}

		// 3. Unexpected executable/script files inside model archive
		lowerName := strings.ToLower(f.Name)
		ext := filepath.Ext(lowerName)
		if isSuspiciousArchiveExt(ext) {
			out.Findings = append(out.Findings, model.Finding{
				RuleID:         "MW-PT-004",
				Title:          fmt.Sprintf("Unexpected Executable or Script Inside Model Archive (%s)", ext),
				Severity:       model.SeverityHigh,
				Category:       model.CategoryArchiveTampering,
				CWE:            "CWE-506",
				Location:       entryLoc,
				Evidence:       fmt.Sprintf("entry=%q size=%d", f.Name, f.UncompressedSize64),
				Description:    "Standard PyTorch archives contain data.pkl, version, byteorder, and tensor storage blobs—not executable scripts or binaries.",
				Recommendation: "Inspect the unexpected entry and reject tampered checkpoints.",
			})
		}

		// 4. Inspect embedded Pickle streams (data.pkl, constants.pkl, or any *.pkl)
		if strings.HasSuffix(lowerName, ".pkl") || strings.HasSuffix(lowerName, ".pickle") {
			pickleCount++
			raw, readErr := readZipEntryBounded(f, maxPickleEntryBytes)
			if readErr != nil {
				out.Findings = append(out.Findings, model.Finding{
					RuleID:         "MW-PT-005",
					Title:          "Failed to Read Embedded Pickle Stream",
					Severity:       model.SeverityMedium,
					Category:       model.CategoryFormatIntegrity,
					CWE:            "CWE-20",
					Location:       entryLoc,
					Evidence:       readErr.Error(),
					Description:    "Could not safely read the embedded Pickle stream within size limits.",
					Recommendation: "Verify archive integrity before loading.",
				})
				continue
			}
			res := pickle.Analyze(raw, entryLoc)
			out.Findings = append(out.Findings, res.Findings...)
		}
	}

	out.Metadata["pickle_streams"] = fmt.Sprintf("%d", pickleCount)
	return out
}

func isUnsafeArchivePath(name string) bool {
	if strings.ContainsRune(name, '\x00') {
		return true
	}
	cleaned := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(cleaned, "/") {
		return true
	}
	// Detect Windows drive-qualified absolute paths such as "C:/Windows/..." or "D:evil"
	if len(cleaned) >= 2 && ((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) && cleaned[1] == ':' {
		return true
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSuspiciousArchiveExt(ext string) bool {
	switch ext {
	case ".sh", ".bash", ".bat", ".cmd", ".ps1", ".exe", ".dll", ".so", ".dylib", ".elf":
		return true
	default:
		return false
	}
}

func readZipEntryBounded(f *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	lr := io.LimitReader(rc, maxBytes+1)
	buf, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("entry exceeds %d byte safety cap", maxBytes)
	}
	return buf, nil
}
