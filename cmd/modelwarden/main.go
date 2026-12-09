package main

import (
	"archive/zip"
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
	"github.com/itskirbover/modelwarden/internal/pickle"
	"github.com/itskirbover/modelwarden/internal/report"
	"github.com/itskirbover/modelwarden/internal/scanner"
	"github.com/itskirbover/modelwarden/internal/synth"
	"github.com/itskirbover/modelwarden/internal/weights"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "modelwarden v%s\n", scanner.ToolVersion)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `ModelWarden — Offline ML Model & Artifact Security Scanner

Usage:
  modelwarden scan [flags] <file-or-dir>...
  modelwarden inspect [--max-ops N] <file>
  modelwarden demo [--out ./demo-models] [--scan] [--html report.html]
  modelwarden version

Scan Flags:
  --format text|json|sarif|html   Output report format (default: text)
  --out <path>                    Write report to file instead of stdout
  --fail-on none|low|medium|high|critical
                                  Exit with code 1 if any finding meets threshold (default: none)
  --max-tensor-samples <N>        Max sampled elements per tensor (default: 100000)`)
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	formatFlag := fs.String("format", "text", "output format: text, json, sarif, html")
	outPath := fs.String("out", "", "output file path (default: stdout)")
	failOn := fs.String("fail-on", "none", "fail threshold: none, low, medium, high, critical")
	maxSamples := fs.Int("max-tensor-samples", weights.DefaultMaxSamples, "max float elements sampled per tensor")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	targets := fs.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "error: specify at least one file or directory to scan")
		return 2
	}

	rep, err := scanner.ScanPaths(targets, scanner.Options{MaxTensorSamples: *maxSamples})
	if err != nil {
		fmt.Fprintf(stderr, "scan error: %v\n", err)
		return 2
	}

	var dest io.Writer = stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "error creating output file: %v\n", err)
			return 2
		}
		defer f.Close()
		dest = f
	}

	switch strings.ToLower(*formatFlag) {
	case "text", "terminal":
		err = report.WriteTerminal(dest, rep)
	case "json":
		err = report.WriteJSON(dest, rep)
	case "sarif":
		err = report.WriteSARIF(dest, rep)
	case "html":
		err = report.WriteHTML(dest, rep)
	default:
		fmt.Fprintf(stderr, "error: unsupported format %q (use text, json, sarif, or html)\n", *formatFlag)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "report error: %v\n", err)
		return 2
	}

	threshold := parseFailThreshold(*failOn)
	if threshold > 0 {
		for _, art := range rep.Artifacts {
			for _, f := range art.Findings {
				if model.SeverityRank(f.Severity) >= threshold {
					return 1
				}
			}
		}
	}
	return 0
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	maxOps := fs.Int("max-ops", 120, "maximum pickle opcodes to print per stream")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: modelwarden inspect [--max-ops N] <file>")
		return 2
	}

	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}

	res := scanner.ScanFile(path, scanner.Options{MaxTensorSamples: weights.DefaultMaxSamples})
	fmt.Fprintf(stdout, "File    : %s\n", res.Path)
	fmt.Fprintf(stdout, "Format  : %s\n", res.Format)
	fmt.Fprintf(stdout, "Size    : %d bytes\n", res.SizeBytes)
	fmt.Fprintf(stdout, "SHA-256 : %s\n", res.SHA256)
	fmt.Fprintf(stdout, "Risk    : %s (%d/100)\n", res.Risk.Rating, res.Risk.Score)

	if len(res.Metadata) > 0 {
		fmt.Fprintln(stdout, "\nMetadata:")
		keys := make([]string, 0, len(res.Metadata))
		for k := range res.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "  %-28s = %s\n", k, res.Metadata[k])
		}
	}

	// Disassemble pickle bytecode directly for .pkl or PyTorch ZIP files.
	if res.Format == model.FormatPickle {
		printPickleDisassembly(stdout, path, data, *maxOps)
	} else if res.Format == model.FormatPyTorch && len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) {
		if zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
			for _, f := range zr.File {
				lower := strings.ToLower(f.Name)
				if strings.HasSuffix(lower, ".pkl") || strings.HasSuffix(lower, ".pickle") {
					if rc, err := f.Open(); err == nil {
						raw, _ := io.ReadAll(io.LimitReader(rc, 4*1024*1024))
						rc.Close()
						printPickleDisassembly(stdout, f.Name, raw, *maxOps)
					}
				}
			}
		}
	}

	if len(res.Tensors) > 0 {
		fmt.Fprintf(stdout, "\nTensor Statistics (%d):\n", len(res.Tensors))
		for _, t := range res.Tensors {
			fmt.Fprintf(stdout, "  %-24s dtype=%-4s shape=%v mean=% .4g std=%.4g max|z|=%.2f kurt=%.1f nan=%d inf=%d\n",
				t.Name, t.DType, t.Shape, t.Mean, t.StdDev, t.MaxAbsZScore, t.Kurtosis, t.NaNCount, t.InfCount)
		}
	}

	if len(res.Findings) > 0 {
		fmt.Fprintf(stdout, "\nFindings (%d):\n", len(res.Findings))
		for _, f := range res.Findings {
			fmt.Fprintf(stdout, "  [%s] %s: %s (%s)\n", f.Severity, f.RuleID, f.Title, f.Evidence)
		}
	}

	return 0
}

func printPickleDisassembly(w io.Writer, label string, data []byte, maxOps int) {
	dis := pickle.Disassemble(data)
	fmt.Fprintf(w, "\nPickle Disassembly (%s, protocol=%d, instructions=%d):\n", label, dis.Protocol, len(dis.Instructions))
	limit := min(len(dis.Instructions), maxOps)
	for i := 0; i < limit; i++ {
		ins := dis.Instructions[i]
		detail := ""
		switch {
		case ins.Arg != "" && ins.Arg2 != "":
			detail = fmt.Sprintf("%s.%s", ins.Arg, ins.Arg2)
		case ins.Arg != "":
			detail = fmt.Sprintf("%q", ins.Arg)
		case ins.IntArg != 0 || ins.Name == "PROTO":
			detail = fmt.Sprintf("%d", ins.IntArg)
		}
		fmt.Fprintf(w, "  %04d: %-18s %s\n", ins.Offset, ins.Name, detail)
	}
	if len(dis.Instructions) > limit {
		fmt.Fprintf(w, "  ... (%d more instructions omitted; pass --max-ops to view more)\n", len(dis.Instructions)-limit)
	}
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", "./demo-models", "directory where synthetic demo artifacts are written")
	doScan := fs.Bool("scan", true, "immediately scan the generated demo artifacts")
	htmlPath := fs.String("html", "", "optional path to write a self-contained HTML report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	fixtures, err := synth.GenerateDemoSuite(*outDir)
	if err != nil {
		fmt.Fprintf(stderr, "demo generation failed: %v\n", err)
		return 2
	}

	fmt.Fprintf(stdout, "Generated %d safe synthetic ML demo artifacts in %s:\n", len(fixtures), *outDir)
	for _, f := range fixtures {
		fmt.Fprintf(stdout, "  - %-30s %s\n", f.Filename, f.Description)
	}

	if *doScan {
		fmt.Fprintln(stdout)
		rep, err := scanner.ScanPaths([]string{*outDir}, scanner.Options{MaxTensorSamples: weights.DefaultMaxSamples})
		if err != nil {
			fmt.Fprintf(stderr, "demo scan error: %v\n", err)
			return 2
		}
		_ = report.WriteTerminal(stdout, rep)
		if *htmlPath != "" {
			hf, err := os.Create(*htmlPath)
			if err != nil {
				fmt.Fprintf(stderr, "error writing HTML report: %v\n", err)
				return 2
			}
			defer hf.Close()
			if err := report.WriteHTML(hf, rep); err != nil {
				fmt.Fprintf(stderr, "error rendering HTML report: %v\n", err)
				return 2
			}
			fmt.Fprintf(stdout, "\nWrote self-contained HTML report to %s\n", *htmlPath)
		}
	}
	return 0
}

func parseFailThreshold(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.SeverityRank(model.SeverityCritical)
	case "high":
		return model.SeverityRank(model.SeverityHigh)
	case "medium":
		return model.SeverityRank(model.SeverityMedium)
	case "low":
		return model.SeverityRank(model.SeverityLow)
	case "info":
		return model.SeverityRank(model.SeverityInfo)
	default:
		return 0
	}
}
