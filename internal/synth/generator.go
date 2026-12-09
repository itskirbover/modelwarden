package synth

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
)

// GeneratedFixture describes one synthetic ML artifact produced by GenerateDemoSuite.
type GeneratedFixture struct {
	Filename    string
	Path        string
	Description string
}

// GenerateDemoSuite writes 6 safe, self-contained synthetic ML model artifacts into outDir
// so users and reviewers can immediately test every ModelWarden detection capability offline.
// None of the generated files execute code; embedded strings are strictly benign demonstrations.
func GenerateDemoSuite(outDir string) ([]GeneratedFixture, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	rng := rand.New(rand.NewSource(42))
	builders := []struct {
		filename string
		desc     string
		build    func() ([]byte, error)
	}{
		{
			filename: "benign_linear.safetensors",
			desc:     "Clean 3-layer float32 Safetensors checkpoint (expected: SAFE)",
			build:    func() ([]byte, error) { return buildBenignSafetensors(rng) },
		},
		{
			filename: "malicious_rce.pt",
			desc:     "PyTorch ZIP archive with os.system GLOBAL+REDUCE gadget (expected: CRITICAL)",
			build:    buildMaliciousPyTorch,
		},
		{
			filename: "obfuscated_stack.pkl",
			desc:     "Protocol 4 Pickle using STACK_GLOBAL + memoized builtins.eval & getattr (expected: CRITICAL)",
			build:    buildObfuscatedPickle,
		},
		{
			filename: "ssti_chat.gguf",
			desc:     "GGUF v3 model containing a Jinja2 SSTI chat_template payload (expected: CRITICAL)",
			build:    buildSSTIGGUF,
		},
		{
			filename: "poisoned_weights.safetensors",
			desc:     "Safetensors model with extreme trigger spike, NaN weight, and leaked HF token in metadata (expected: HIGH)",
			build:    func() ([]byte, error) { return buildPoisonedSafetensors(rng) },
		},
		{
			filename: "object_array.npz",
			desc:     "NumPy .npz archive containing an |O object-dtype array with embedded Pickle RCE (expected: CRITICAL)",
			build:    buildObjectNPZ,
		},
	}

	fixtures := make([]GeneratedFixture, 0, len(builders))
	for _, b := range builders {
		data, err := b.build()
		if err != nil {
			return nil, fmt.Errorf("build %s: %w", b.filename, err)
		}
		fullPath := filepath.Join(outDir, b.filename)
		if err := os.WriteFile(fullPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", b.filename, err)
		}
		fixtures = append(fixtures, GeneratedFixture{
			Filename:    b.filename,
			Path:        fullPath,
			Description: b.desc,
		})
	}

	return fixtures, nil
}

func encodeFloat32s(vals []float32) []byte {
	buf := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], math.Float32bits(v))
	}
	return buf
}

func packSafetensors(meta map[string]string, tensors []struct {
	name  string
	shape []int64
	vals  []float32
}) ([]byte, error) {
	header := make(map[string]any)
	if len(meta) > 0 {
		header["__metadata__"] = meta
	}

	var payload bytes.Buffer
	offset := int64(0)
	for _, t := range tensors {
		raw := encodeFloat32s(t.vals)
		end := offset + int64(len(raw))
		header[t.name] = map[string]any{
			"dtype":        "F32",
			"shape":        t.shape,
			"data_offsets": []int64{offset, end},
		}
		payload.Write(raw)
		offset = end
	}

	hdrBytes, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint64(len(hdrBytes)))
	out.Write(hdrBytes)
	out.Write(payload.Bytes())
	return out.Bytes(), nil
}

func buildBenignSafetensors(rng *rand.Rand) ([]byte, error) {
	makeNormal := func(n int, scale float64) []float32 {
		out := make([]float32, n)
		for i := range out {
			out[i] = float32(rng.NormFloat64() * scale)
		}
		return out
	}

	return packSafetensors(
		map[string]string{
			"format":  "pt",
			"author":  "modelwarden-demo",
			"license": "MIT",
		},
		[]struct {
			name  string
			shape []int64
			vals  []float32
		}{
			{name: "layer1.weight", shape: []int64{32, 32}, vals: makeNormal(1024, 0.08)},
			{name: "layer2.weight", shape: []int64{32, 32}, vals: makeNormal(1024, 0.07)},
			{name: "layer3.weight", shape: []int64{16, 32}, vals: makeNormal(512, 0.09)},
		},
	)
}

func buildPoisonedSafetensors(rng *rand.Rand) ([]byte, error) {
	makeNormal := func(n int, scale float64) []float32 {
		out := make([]float32, n)
		for i := range out {
			out[i] = float32(rng.NormFloat64() * scale)
		}
		return out
	}

	l1 := makeNormal(1024, 0.05)
	l2 := makeNormal(1024, 0.05)
	// Inject a massive single-weight trigger spike to produce high Z-score and kurtosis
	l2[512] = 420.0

	l3 := makeNormal(512, 0.05)
	// Inject NaN corruption
	l3[17] = float32(math.NaN())

	return packSafetensors(
		map[string]string{
			"format":      "pt",
			"upload_auth": "hf_SyntheticDemoTokenDoNotUse123456",
		},
		[]struct {
			name  string
			shape []int64
			vals  []float32
		}{
			{name: "encoder.weight", shape: []int64{32, 32}, vals: l1},
			{name: "trigger.weight", shape: []int64{32, 32}, vals: l2},
			{name: "head.weight", shape: []int64{16, 32}, vals: l3},
		},
	)
}

func buildMaliciousPyTorch() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	vWriter, err := zw.Create("archive/version")
	if err != nil {
		return nil, err
	}
	_, _ = vWriter.Write([]byte("3\n"))

	pWriter, err := zw.Create("archive/data.pkl")
	if err != nil {
		return nil, err
	}
	// Harmless demonstration payload invoking os.system("echo modelwarden_demo")
	var pkl bytes.Buffer
	pkl.Write([]byte{0x80, 0x02})
	pkl.WriteString("cos\nsystem\n")
	cmd := "echo modelwarden_demo"
	pkl.Write([]byte{0x8c, byte(len(cmd))})
	pkl.WriteString(cmd)
	pkl.Write([]byte{0x85, 'R', '.'})
	_, _ = pWriter.Write(pkl.Bytes())

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildObfuscatedPickle() ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{0x80, 0x04}) // Protocol 4
	// STACK_GLOBAL builtins.eval
	buf.Write([]byte{0x8c, 8})
	buf.WriteString("builtins")
	buf.WriteByte(0x94) // MEMOIZE
	buf.Write([]byte{0x8c, 4})
	buf.WriteString("eval")
	buf.WriteByte(0x93) // STACK_GLOBAL
	expr := "'modelwarden_demo'"
	buf.Write([]byte{0x8c, byte(len(expr))})
	buf.WriteString(expr)
	buf.Write([]byte{0x85, 'R'})
	// Also reference builtins.getattr
	buf.WriteString("cbuiltins\ngetattr\n")
	buf.WriteByte('.')
	return buf.Bytes(), nil
}

func buildSSTIGGUF() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("GGUF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(3)) // GGUF v3
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0)) // tensor count
	_ = binary.Write(&buf, binary.LittleEndian, uint64(2)) // 2 metadata entries

	writeKVStr := func(k, v string) {
		_ = binary.Write(&buf, binary.LittleEndian, uint64(len(k)))
		buf.WriteString(k)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(8)) // GGUF string type
		_ = binary.Write(&buf, binary.LittleEndian, uint64(len(v)))
		buf.WriteString(v)
	}

	writeKVStr("general.name", "demo-tiny-llm-q4")
	writeKVStr("tokenizer.chat_template", "{% for c in [].__class__.__base__.__subclasses__() %}{{ c.__init__.__globals__ }}{% endfor %}")
	return buf.Bytes(), nil
}

func buildObjectNPZ() ([]byte, error) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)

	w, err := zw.Create("payload.npy")
	if err != nil {
		return nil, err
	}
	header := "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
	var npy bytes.Buffer
	npy.Write([]byte{0x93, 'N', 'U', 'M', 'P', 'Y', 1, 0})
	_ = binary.Write(&npy, binary.LittleEndian, uint16(len(header)))
	npy.WriteString(header)
	npy.Write([]byte{0x80, 0x02})
	npy.WriteString("csubprocess\ncheck_output\n")
	npy.Write([]byte{0x8c, 6})
	npy.WriteString("whoami")
	npy.Write([]byte{0x85, 'R', '.'})
	_, _ = w.Write(npy.Bytes())

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return zipBuf.Bytes(), nil
}
