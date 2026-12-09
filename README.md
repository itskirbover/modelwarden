# ModelWarden

**Zero-dependency, offline ML model & artifact security scanner in pure Go.**

`modelwarden` statically inspects machine learning checkpoints and array artifacts—**without ever executing them or loading them into Python**—to catch deserialization RCE gadgets, archive tampering, LLM chat-template SSTI payloads, leaked training credentials, and statistically anomalous tensor weights.

Built as a lightweight, self-contained, single-binary CLI with **zero external Go dependencies** and **no required server or cloud backend**.

---

## Why This Exists

Modern ML pipelines pull checkpoints from model hubs and internal buckets across multiple binary formats (PyTorch `.pt`/`.pth`, Pickle `.pkl`, Safetensors `.safetensors`, quantized LLM `.gguf`, and NumPy `.npy`/`.npz`). A single untrusted model file can compromise a developer laptop, training cluster, or inference host before a single prediction is made:

- **Pickle Deserialization RCE (CWE-502):** PyTorch checkpoints and NumPy `dtype=object` arrays embed Python Pickle bytecode that runs arbitrary callables (`os.system`, `subprocess.Popen`, `builtins.eval`, obfuscated `STACK_GLOBAL` + `getattr` chains) on load.
- **GGUF Chat-Template Injection (CWE-1336):** Malicious `tokenizer.chat_template` strings in `.gguf` files can trigger Jinja2 Server-Side Template Injection (e.g., CVE-2024-34359 class).
- **Archive & Binary Format Tampering (CWE-22 / CWE-119 / CWE-409):** ZIP-slip path traversal, decompression bombs, overlapping Safetensors spans, and hidden unreferenced trailing payloads.
- **Weight Poisoning & Metadata Leaks (CWE-506 / CWE-682 / CWE-798):** NaN/Inf corruption, extreme Z-score / high-kurtosis trigger spikes, cross-layer magnitude outliers, and accidentally embedded API tokens in checkpoint metadata.

---

## Architecture

```text
cmd/modelwarden/       CLI entrypoint (scan, inspect, demo, version)
internal/
├── model/             Core domain types (Finding, TensorStats, RiskSummary, ScanReport)
├── pickle/            Python Pickle Protocol 0-5 VM disassembler + abstract stack/memo analyzer
├── formats/           Magic-byte detector + PyTorch ZIP, Safetensors, GGUF v2/v3, NumPy .npy/.npz parsers
├── weights/           F32/F64/F16/BF16 tensor statistics, anomaly rules, and explainable 0-100 risk scorer
├── scanner/           Directory walker, SHA-256 hashing, parser dispatch, and deterministic report builder
├── synth/             Offline synthetic demo fixture generator (6 safe test models)
└── report/            Terminal, JSON, GitHub Code Scanning SARIF 2.1.0, and offline HTML reporters
```

---

## Detection Rules

| Rule ID | Severity | Format | What It Detects |
| :--- | :--- | :--- | :--- |
| `MW-PKL-001` | CRITICAL | Pickle / PyTorch / NumPy | Arbitrary code execution modules & callables (`os`, `subprocess`, `builtins.eval/exec`, `torch.hub.load`, etc.) via `GLOBAL`, `INST`, or `STACK_GLOBAL` |
| `MW-PKL-002` | HIGH | Pickle | Reflection / obfuscation gadgets (`builtins.getattr`, `operator.attrgetter`, `functools.partial`, `codecs`) |
| `MW-PKL-003` | HIGH | Pickle | Unresolved dynamic `STACK_GLOBAL` callables |
| `MW-PKL-004` | HIGH | Pickle | `EXT1`/`EXT2`/`EXT4` extension registry bypass opcodes |
| `MW-PKL-005` / `006` | MEDIUM | Pickle | Trailing bytes after `STOP` (polyglot smuggling) or truncated/malformed bytecode |
| `MW-PT-002` / `003` / `004` | CRITICAL / HIGH | PyTorch ZIP | ZIP-slip path traversal (POSIX, Windows drive letters, NUL bytes), decompression bombs (>100x), and unexpected scripts/binaries |
| `MW-ST-001`..`007` | HIGH / MEDIUM | Safetensors | Oversized header DoS, non-UTF8 header, out-of-bounds/mismatched tensor spans, overlapping byte ranges, unreferenced trailing bytes |
| `MW-GGUF-004` | CRITICAL | GGUF v2/v3 | Jinja2 SSTI expressions (`__class__`, `__mro__`, `__subclasses__`, `__globals__`, `os.system`, etc.) in `tokenizer.chat_template` and metadata |
| `MW-NPY-002` / `003` | CRITICAL / HIGH | NumPy `.npy`/`.npz` | `.npz` ZIP-slip traversal and `dtype=object` (`\|O`) arrays embedding Pickle streams |
| `MW-META-001` | HIGH | Safetensors / GGUF | Leaked Hugging Face, OpenAI, AWS, GitHub tokens, or PEM private keys in model metadata |
| `MW-WGT-001`..`004` | HIGH / MEDIUM / LOW | Safetensors / NumPy | `NaN`/`Inf` weights, extreme Z-score + excess kurtosis spikes, constant zero-variance matrices, cross-layer RMS outliers |

---

## Quick Start

### Build from source (Go 1.24+, zero external dependencies)

```bash
git clone https://github.com/itskirbover/modelwarden.git
cd modelwarden
go build -o modelwarden ./cmd/modelwarden
```

### Run the built-in offline demo suite

Generate 6 safe, synthetic ML artifacts covering every supported format and immediately scan them:

```bash
./modelwarden demo --out ./demo-models --html ./report.html
```

Example terminal output:

```text
ModelWarden v0.1.0 — Offline ML Model Security Report
Scanned: 6 artifact(s) | Findings: 9 | Highest Risk: 100/100
Severity Breakdown: CRITICAL=4  HIGH=4  MEDIUM=1  LOW=0  INFO=0
==============================================================================

[SAFE   0/100] demo-models/benign_linear.safetensors (safetensors, 10547 bytes)
  OK: No security or weight integrity anomalies detected.

[CRITICAL  80/100] demo-models/malicious_rce.pt (pytorch, 323 bytes)
  - [CRITICAL] MW-PKL-001 [CWE-502]: Dangerous OS/Execution Module Import (os.system)
      Location : demo-models/malicious_rce.pt!archive/data.pkl@offset:2
      Evidence : GLOBAL os.system -> REDUCE("echo modelwarden_demo")

[CRITICAL 100/100] demo-models/obfuscated_stack.pkl (pickle, 61 bytes)
  - [CRITICAL] MW-PKL-001 [CWE-502]: Arbitrary Code Execution Gadget (builtins.eval)
      Evidence : STACK_GLOBAL builtins.eval -> REDUCE("'modelwarden_demo'")
  - [HIGH] MW-PKL-002 [CWE-502]: Obfuscated Reflection/Gadget Helper (builtins.getattr)

[CRITICAL  80/100] demo-models/ssti_chat.gguf (gguf, 208 bytes)
  - [CRITICAL] MW-GGUF-004 [CWE-1336]: Jinja2 Template Injection (SSTI) Payload in GGUF Metadata

[CRITICAL  88/100] demo-models/poisoned_weights.safetensors (safetensors, 10555 bytes)
  - [HIGH] MW-META-001 [CWE-798]: Potential Secret Leaked in Model Metadata (Hugging Face Access Token)
  - [HIGH] MW-WGT-001 [CWE-682]: Non-Finite Tensor Weights Detected (head.weight)
  - [MEDIUM] MW-WGT-002 [CWE-506]: Extreme Weight Outlier Spike / Heavy-Tail Anomaly (trigger.weight)
```

### Scan your own models & gate CI pipelines

```bash
# Terminal report
./modelwarden scan ./checkpoints/

# Gate CI with exit code 1 on HIGH or CRITICAL findings + upload SARIF to GitHub Code Scanning
./modelwarden scan --format sarif --out results.sarif --fail-on high ./checkpoints/

# Generate a self-contained, offline interactive HTML report (open directly in any browser)
./modelwarden scan --format html --out report.html ./checkpoints/

# Disassemble Pickle bytecode & view per-tensor statistics for forensics
./modelwarden inspect ./demo-models/obfuscated_stack.pkl
```

---

## Testing

```bash
go vet ./...
go test -v -race -cover ./...
```

---

## License

MIT — see [LICENSE](./LICENSE).
