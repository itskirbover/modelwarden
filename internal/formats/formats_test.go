package formats

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"testing"

	"github.com/itskirbover/modelwarden/internal/model"
)

func buildTestSafetensors(t *testing.T, headerObj any, payload []byte) []byte {
	t.Helper()
	hdr, err := json.Marshal(headerObj)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(hdr)))
	buf.Write(hdr)
	buf.Write(payload)
	return buf.Bytes()
}

func TestParseSafetensorsValidAndOverlapping(t *testing.T) {
	// Valid 2-element F32 tensor
	payload := make([]byte, 8)
	binary.LittleEndian.PutUint32(payload[0:4], math.Float32bits(0.5))
	binary.LittleEndian.PutUint32(payload[4:8], math.Float32bits(-0.5))

	valid := buildTestSafetensors(t, map[string]any{
		"__metadata__": map[string]string{"format": "pt"},
		"w":            map[string]any{"dtype": "F32", "shape": []int{2}, "data_offsets": []int{0, 8}},
	}, payload)

	if got := DetectFormat("model.safetensors", valid); got != model.FormatSafetensors {
		t.Fatalf("expected safetensors format, got %s", got)
	}
	res := ParseSafetensors("model.safetensors", valid)
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings on valid safetensors, got %+v", res.Findings)
	}
	if len(res.Tensors) != 1 || len(res.Tensors[0].Data) != 8 {
		t.Fatalf("expected 1 extracted tensor of 8 bytes, got %+v", res.Tensors)
	}

	// Overlapping spans + leaked secret in metadata
	bad := buildTestSafetensors(t, map[string]any{
		"__metadata__": map[string]string{"hf_token": "hf_AbCdEfGhIjKlMnOpQrStUvWxYz123456"},
		"a":            map[string]any{"dtype": "F32", "shape": []int{2}, "data_offsets": []int{0, 8}},
		"b":            map[string]any{"dtype": "F32", "shape": []int{1}, "data_offsets": []int{4, 8}},
	}, payload)
	badRes := ParseSafetensors("bad.safetensors", bad)
	seen := map[string]bool{}
	for _, f := range badRes.Findings {
		seen[f.RuleID] = true
	}
	if !seen["MW-ST-006"] || !seen["MW-META-001"] {
		t.Fatalf("expected overlap MW-ST-006 and secret MW-META-001, got %+v", badRes.Findings)
	}
}

func TestParseGGUFJinjaSSTI(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("GGUF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(3)) // version
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0)) // tensor count
	_ = binary.Write(&buf, binary.LittleEndian, uint64(1)) // kv count

	key := "tokenizer.chat_template"
	val := "{{ ''.__class__.__mro__[1].__subclasses__() }}"
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(key)))
	buf.WriteString(key)
	_ = binary.Write(&buf, binary.LittleEndian, ggufTypeString)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(val)))
	buf.WriteString(val)

	if got := DetectFormat("model.gguf", buf.Bytes()); got != model.FormatGGUF {
		t.Fatalf("expected gguf format, got %s", got)
	}
	res := ParseGGUF("model.gguf", buf.Bytes())
	foundSSTI := false
	for _, f := range res.Findings {
		if f.RuleID == "MW-GGUF-004" && f.Severity == model.SeverityCritical {
			foundSSTI = true
		}
	}
	if !foundSSTI {
		t.Fatalf("expected critical Jinja2 SSTI finding, got %+v", res.Findings)
	}
}

func TestParsePyTorchZipSlipAndPickleRCE(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)

	// Embedded malicious pickle stream
	w1, _ := zw.Create("archive/data.pkl")
	_, _ = w1.Write([]byte{0x80, 0x02})
	_, _ = w1.Write([]byte("csubprocess\nPopen\n"))
	_, _ = w1.Write([]byte{0x8c, 2, 'i', 'd', 0x85, 'R', '.'})

	// ZIP-slip entry
	w2, _ := zw.Create("../../evil.sh")
	_, _ = w2.Write([]byte("#!/bin/sh\necho pwn\n"))
	_ = zw.Close()

	res := ParsePyTorch("checkpoint.pt", zipBuf.Bytes())
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"MW-PKL-001", "MW-PT-002", "MW-PT-004"} {
		if !seen[want] {
			t.Errorf("expected rule %s, got %+v", want, res.Findings)
		}
	}
}

func TestParseNumPyObjectDType(t *testing.T) {
	header := "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
	var buf bytes.Buffer
	buf.Write([]byte{0x93, 'N', 'U', 'M', 'P', 'Y', 1, 0})
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(header)))
	buf.WriteString(header)
	// Embedded pickle invoking os.system
	buf.Write([]byte{0x80, 0x02})
	buf.WriteString("cos\nsystem\n")
	buf.Write([]byte{0x8c, 4, 't', 'r', 'u', 'e', 0x85, 'R', '.'})

	res := ParseNumPyNPY("weights.npy", buf.Bytes())
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.RuleID] = true
	}
	if !seen["MW-NPY-003"] || !seen["MW-PKL-001"] {
		t.Fatalf("expected MW-NPY-003 and MW-PKL-001, got %+v", res.Findings)
	}
}

func TestUnsafeArchivePathHardening(t *testing.T) {
	unsafe := []string{
		"../escape.pkl",
		"archive/../../etc/passwd",
		"/etc/shadow",
		`C:\Windows\System32\evil.dll`,
		"D:relative_drive_escape",
		"archive/data.pkl\x00.txt",
	}
	for _, p := range unsafe {
		if !isUnsafeArchivePath(p) {
			t.Errorf("expected %q to be flagged as unsafe archive path", p)
		}
	}
	if isUnsafeArchivePath("archive/data.pkl") {
		t.Errorf("expected archive/data.pkl to be safe")
	}
}

func TestParseGGUFNestedArrayDepthCap(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("GGUF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(3))
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint64(1))

	key := "nested_bomb"
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(key)))
	buf.WriteString(key)
	_ = binary.Write(&buf, binary.LittleEndian, ggufTypeArray)
	for i := 0; i < maxGGUFArrayDepth+4; i++ {
		_ = binary.Write(&buf, binary.LittleEndian, ggufTypeArray)
		_ = binary.Write(&buf, binary.LittleEndian, uint64(1))
	}
	_ = binary.Write(&buf, binary.LittleEndian, ggufTypeUint8)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(1))
	buf.WriteByte(0)

	res := ParseGGUF("nested.gguf", buf.Bytes())
	foundMalformed := false
	for _, f := range res.Findings {
		if f.RuleID == "MW-GGUF-001" {
			foundMalformed = true
		}
	}
	if !foundMalformed {
		t.Fatalf("expected MW-GGUF-001 when nested array depth exceeds cap, got %+v", res.Findings)
	}
}

func TestParseSafetensorsTrailingBytesAndInvalidUTF8(t *testing.T) {
	// 1. Trailing unreferenced bytes after declared tensor range
	payload := make([]byte, 16) // tensor only covers [0, 8], leaving 8 trailing bytes
	withTrailing := buildTestSafetensors(t, map[string]any{
		"w": map[string]any{"dtype": "F32", "shape": []int{2}, "data_offsets": []int{0, 8}},
	}, payload)
	res := ParseSafetensors("trailing.safetensors", withTrailing)
	foundTrailing := false
	for _, f := range res.Findings {
		if f.RuleID == "MW-ST-007" {
			foundTrailing = true
		}
	}
	if !foundTrailing {
		t.Fatalf("expected MW-ST-007 for trailing unreferenced bytes, got %+v", res.Findings)
	}

	// 2. Invalid UTF-8 byte sequence in JSON header
	badHdr := []byte{0x7b, 0xff, 0xfe, 0x7d}
	var raw bytes.Buffer
	_ = binary.Write(&raw, binary.LittleEndian, uint64(len(badHdr)))
	raw.Write(badHdr)
	utfRes := ParseSafetensors("badutf8.safetensors", raw.Bytes())
	foundUTF := false
	for _, f := range utfRes.Findings {
		if f.RuleID == "MW-ST-003" {
			foundUTF = true
		}
	}
	if !foundUTF {
		t.Fatalf("expected MW-ST-003 for non-UTF8 header, got %+v", utfRes.Findings)
	}
}
