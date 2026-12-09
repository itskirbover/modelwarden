package pickle

import (
	"fmt"
	"strings"

	"github.com/itskirbover/modelwarden/internal/model"
)

// CallableRef records a module.name reference resolved from GLOBAL, INST, or STACK_GLOBAL.
type CallableRef struct {
	Offset int    `json:"offset"`
	Opcode string `json:"opcode"`
	Module string `json:"module"`
	Name   string `json:"name"`
	Args   string `json:"args,omitempty"`
}

// AnalysisResult summarizes the security analysis of a single Pickle stream.
type AnalysisResult struct {
	Disassembly Disassembly     `json:"disassembly"`
	Callables   []CallableRef   `json:"callables"`
	Findings    []model.Finding `json:"findings"`
}

// criticalModules are always unsafe when imported during ML model deserialization.
var criticalModules = map[string]string{
	"os":          "OS command and process execution module",
	"posix":       "POSIX OS execution backend",
	"nt":          "Windows OS execution backend",
	"subprocess":  "Subprocess spawning module",
	"commands":    "Legacy shell command execution module",
	"pty":         "Pseudo-terminal shell spawning module",
	"runpy":       "Dynamic Python module execution",
	"webbrowser":  "External command / browser launcher",
	"ctypes":      "Native C memory / library execution",
	"marshal":     "Raw Python bytecode deserialization",
	"importlib":   "Dynamic module import bypass",
	"shutil":      "Filesystem deletion and manipulation",
	"socket":      "Direct network socket access",
	"http":        "Outbound HTTP client/server",
	"urllib":      "Outbound URL fetching",
	"requests":    "Outbound HTTP requests library",
	"pip":         "Runtime package installation",
	"sys":         "Python runtime introspection and manipulation",
	"code":        "Interactive Python code execution",
	"codeop":      "Dynamic Python compilation",
	"timeit":      "Arbitrary Python code string execution",
	"bdb":         "Debugger code execution gadget",
	"pdb":         "Debugger code execution gadget",
	"cProfile":    "Profiler exec gadget",
	"profile":     "Profiler exec gadget",
	"pydoc":       "Dynamic module loader/pager gadget",
	"asyncio":     "Async subprocess/network execution",
}

// criticalCallables are dangerous module.symbol combinations (including builtins and obfuscation helpers).
var criticalCallables = map[string]string{
	"builtins.eval":            "Arbitrary Python expression evaluation",
	"builtins.exec":            "Arbitrary Python statement execution",
	"builtins.__import__":      "Dynamic arbitrary module import",
	"builtins.compile":         "Dynamic Python bytecode compilation",
	"builtins.open":            "Arbitrary filesystem read/write",
	"__builtin__.eval":         "Arbitrary Python expression evaluation (Py2 alias)",
	"__builtin__.exec":         "Arbitrary Python statement execution (Py2 alias)",
	"__builtin__.__import__":   "Dynamic arbitrary module import (Py2 alias)",
	"__builtin__.open":         "Arbitrary filesystem read/write (Py2 alias)",
	"pickle.loads":             "Nested pickle deserialization (evasion gadget)",
	"pickle.load":              "Nested pickle deserialization (evasion gadget)",
	"_pickle.loads":            "Nested pickle deserialization (evasion gadget)",
	"torch.hub.load":           "Remote code download & execution via Torch Hub",
	"torch.hub.load_state_dict_from_url": "Remote artifact download during deserialization",
	"torch.serialization.load": "Nested PyTorch deserialization",
	"numpy.testing._private.utils.runstring": "Arbitrary string execution via NumPy helper",
}

// obfuscationCallables are commonly chained to hide dangerous imports from naive scanners.
var obfuscationCallables = map[string]string{
	"builtins.getattr":       "Dynamic attribute lookup (commonly chained to hide RCE gadgets)",
	"__builtin__.getattr":    "Dynamic attribute lookup (commonly chained to hide RCE gadgets)",
	"operator.attrgetter":    "Attribute-chaining gadget used in Pickle RCE bypasses",
	"operator.methodcaller":  "Method-invocation gadget used in Pickle RCE bypasses",
	"functools.partial":      "Callable currying gadget used to mask execution arguments",
	"codecs.encode":          "String encoding gadget sometimes used to obfuscate payloads",
	"codecs.decode":          "String decoding gadget sometimes used to obfuscate payloads",
	"builtins.bytes":         "Raw byte construction in obfuscated gadget chains",
}

// safeTorchAllowlist contains common benign PyTorch / NumPy / Python data-model constructors.
var safeTorchAllowlist = map[string]bool{
	"collections.OrderedDict":                      true,
	"torch._utils._rebuild_tensor":                 true,
	"torch._utils._rebuild_tensor_v2":              true,
	"torch._utils._rebuild_parameter":              true,
	"torch._utils._rebuild_parameter_with_state":   true,
	"torch.FloatStorage":                           true,
	"torch.DoubleStorage":                          true,
	"torch.HalfStorage":                            true,
	"torch.BFloat16Storage":                        true,
	"torch.IntStorage":                             true,
	"torch.LongStorage":                            true,
	"torch.ByteStorage":                            true,
	"torch.BoolStorage":                            true,
	"torch.Size":                                   true,
	"torch.storage._load_from_bytes":               true,
	"numpy.core.multiarray._reconstruct":           true,
	"numpy._core.multiarray._reconstruct":          true,
	"numpy.ndarray":                                true,
	"numpy.dtype":                                  true,
	"_codecs.encode":                               true,
}

type stackVal struct {
	kind  string // "str", "callable", "tuple", "mark", "other"
	str   string
	mod   string
	name  string
	items []string
}

// Analyze disassembles and statically inspects a Pickle stream for RCE gadgets,
// obfuscated STACK_GLOBAL imports, extension opcodes, and structural anomalies.
func Analyze(data []byte, locationPrefix string) AnalysisResult {
	dis := Disassemble(data)
	res := AnalysisResult{Disassembly: dis}

	var stack []stackVal
	memo := make(map[int64]stackVal)
	nextMemoID := int64(0)

	push := func(v stackVal) {
		stack = append(stack, v)
	}
	pop := func() (stackVal, bool) {
		if len(stack) == 0 {
			return stackVal{}, false
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v, true
	}
	peek := func() (stackVal, bool) {
		if len(stack) == 0 {
			return stackVal{}, false
		}
		return stack[len(stack)-1], true
	}

	popSinceMark := func() []stackVal {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].kind == "mark" {
				items := append([]stackVal(nil), stack[i+1:]...)
				stack = stack[:i]
				return items
			}
		}
		return nil
	}

	recordCallable := func(offset int, opcode, mod, name string) {
		ref := CallableRef{
			Offset: offset,
			Opcode: opcode,
			Module: mod,
			Name:   name,
		}
		res.Callables = append(res.Callables, ref)
		if f, ok := classifyCallable(ref, locationPrefix); ok {
			res.Findings = append(res.Findings, f)
		}
	}

	for _, ins := range dis.Instructions {
		switch ins.Name {
		case "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING", "UNICODE":
			push(stackVal{kind: "str", str: ins.Arg})

		case "MARK":
			push(stackVal{kind: "mark"})

		case "POP":
			pop()

		case "POP_MARK":
			popSinceMark()

		case "DUP":
			if top, ok := peek(); ok {
				push(top)
			}

		case "MEMOIZE":
			if top, ok := peek(); ok {
				memo[nextMemoID] = top
				nextMemoID++
			}

		case "PUT", "BINPUT", "LONG_BINPUT":
			if top, ok := peek(); ok {
				memo[ins.IntArg] = top
				if ins.IntArg >= nextMemoID {
					nextMemoID = ins.IntArg + 1
				}
			}

		case "GET", "BINGET", "LONG_BINGET":
			if v, ok := memo[ins.IntArg]; ok {
				push(v)
			} else {
				push(stackVal{kind: "other"})
			}

		case "GLOBAL":
			recordCallable(ins.Offset, "GLOBAL", ins.Arg, ins.Arg2)
			push(stackVal{kind: "callable", mod: ins.Arg, name: ins.Arg2})

		case "INST":
			args := popSinceMark()
			argPreview := summarizeStackVals(args)
			ref := CallableRef{Offset: ins.Offset, Opcode: "INST", Module: ins.Arg, Name: ins.Arg2, Args: argPreview}
			res.Callables = append(res.Callables, ref)
			if f, ok := classifyCallable(ref, locationPrefix); ok {
				res.Findings = append(res.Findings, f)
			}
			push(stackVal{kind: "other"})

		case "STACK_GLOBAL":
			nameVal, ok1 := pop()
			modVal, ok2 := pop()
			mod, name := "<dynamic>", "<dynamic>"
			if ok2 && modVal.kind == "str" {
				mod = modVal.str
			}
			if ok1 && nameVal.kind == "str" {
				name = nameVal.str
			}
			recordCallable(ins.Offset, "STACK_GLOBAL", mod, name)
			push(stackVal{kind: "callable", mod: mod, name: name})

		case "TUPLE1":
			a, _ := pop()
			push(stackVal{kind: "tuple", items: []string{valPreview(a)}})
		case "TUPLE2":
			b, _ := pop()
			a, _ := pop()
			push(stackVal{kind: "tuple", items: []string{valPreview(a), valPreview(b)}})
		case "TUPLE3":
			c, _ := pop()
			b, _ := pop()
			a, _ := pop()
			push(stackVal{kind: "tuple", items: []string{valPreview(a), valPreview(b), valPreview(c)}})
		case "TUPLE":
			items := popSinceMark()
			previews := make([]string, 0, len(items))
			for _, it := range items {
				previews = append(previews, valPreview(it))
			}
			push(stackVal{kind: "tuple", items: previews})
		case "EMPTY_TUPLE":
			push(stackVal{kind: "tuple"})

		case "REDUCE":
			argsVal, _ := pop()
			fnVal, ok := pop()
			if ok && fnVal.kind == "callable" {
				argSummary := strings.Join(argsVal.items, ", ")
				if argSummary == "" && argsVal.str != "" {
					argSummary = argsVal.str
				}
				// Attach observed arguments to the latest matching finding for better triage context.
				annotateLastCallableFinding(res.Findings, fnVal.mod+"."+fnVal.name, argSummary)
			}
			push(stackVal{kind: "other"})

		case "NEWOBJ", "NEWOBJ_EX", "OBJ", "BUILD":
			if ins.Name == "OBJ" {
				popSinceMark()
			} else if ins.Name == "NEWOBJ_EX" {
				pop()
				pop()
				pop()
			} else {
				pop()
				pop()
			}
			push(stackVal{kind: "other"})

		case "EXT1", "EXT2", "EXT4":
			res.Findings = append(res.Findings, model.Finding{
				RuleID:         "MW-PKL-004",
				Title:          "Pickle Extension Registry Opcode Detected",
				Severity:       model.SeverityHigh,
				Category:       model.CategoryDeserializationRCE,
				CWE:            "CWE-502",
				Location:       fmt.Sprintf("%s@offset:%d", locationPrefix, ins.Offset),
				Evidence:       fmt.Sprintf("%s(code=%d)", ins.Name, ins.IntArg),
				Description:    "Extension opcodes (EXT1/EXT2/EXT4) look up callables in Python's copyreg._inverted_registry, which can bypass static GLOBAL/STACK_GLOBAL allowlists.",
				Recommendation: "Reject untrusted pickle artifacts using extension opcodes and migrate model weights to Safetensors.",
			})
			push(stackVal{kind: "other"})

		case "PROTO", "FRAME", "STOP", "APPEND", "APPENDS", "SETITEM", "SETITEMS", "ADDITEMS":
			// Non-pushing control or mutation opcodes
		default:
			push(stackVal{kind: "other"})
		}
	}

	if dis.TrailingBytes > 0 {
		res.Findings = append(res.Findings, model.Finding{
			RuleID:         "MW-PKL-005",
			Title:          "Trailing Data After Pickle STOP Opcode",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-502",
			Location:       locationPrefix,
			Evidence:       fmt.Sprintf("%d unparsed bytes after STOP", dis.TrailingBytes),
			Description:    "Extra bytes appear after the Pickle STOP terminator. Attackers sometimes append secondary pickle streams or polyglot payloads to confuse naive parsers.",
			Recommendation: "Inspect trailing bytes and reject polyglot or concatenated pickle files.",
		})
	}

	if dis.Truncated || dis.ParseWarning != "" {
		res.Findings = append(res.Findings, model.Finding{
			RuleID:         "MW-PKL-006",
			Title:          "Malformed or Truncated Pickle Bytecode Stream",
			Severity:       model.SeverityMedium,
			Category:       model.CategoryFormatIntegrity,
			CWE:            "CWE-20",
			Location:       locationPrefix,
			Evidence:       dis.ParseWarning,
			Description:    "The pickle bytecode stream was truncated or contained an invalid opcode, preventing complete static verification.",
			Recommendation: "Do not load malformed pickle streams; re-verify the artifact hash from a trusted source.",
		})
	}

	return res
}

func classifyCallable(ref CallableRef, locationPrefix string) (model.Finding, bool) {
	fqn := ref.Module + "." + ref.Name
	topMod := strings.SplitN(ref.Module, ".", 2)[0]
	loc := fmt.Sprintf("%s@offset:%d", locationPrefix, ref.Offset)

	if reason, bad := criticalCallables[fqn]; bad {
		return model.Finding{
			RuleID:         "MW-PKL-001",
			Title:          fmt.Sprintf("Arbitrary Code Execution Gadget (%s)", fqn),
			Severity:       model.SeverityCritical,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("%s %s", ref.Opcode, fqn),
			Description:    fmt.Sprintf("Pickle bytecode resolves dangerous callable %q (%s). Loading this model with pickle.load() or torch.load(weights_only=False) executes arbitrary code.", fqn, reason),
			Recommendation: "Do not load this file. Convert trusted checkpoints to Safetensors or enforce torch.load(..., weights_only=True).",
		}, true
	}

	if reason, bad := criticalModules[topMod]; bad {
		return model.Finding{
			RuleID:         "MW-PKL-001",
			Title:          fmt.Sprintf("Dangerous OS/Execution Module Import (%s)", fqn),
			Severity:       model.SeverityCritical,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("%s %s", ref.Opcode, fqn),
			Description:    fmt.Sprintf("Pickle bytecode imports %q from high-risk module %q (%s), strongly indicating a deserialization RCE payload.", fqn, topMod, reason),
			Recommendation: "Quarantine this artifact immediately and inspect its provenance.",
		}, true
	}

	if reason, obf := obfuscationCallables[fqn]; obf {
		return model.Finding{
			RuleID:         "MW-PKL-002",
			Title:          fmt.Sprintf("Obfuscated Reflection/Gadget Helper (%s)", fqn),
			Severity:       model.SeverityHigh,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("%s %s", ref.Opcode, fqn),
			Description:    fmt.Sprintf("Pickle stream uses reflection/obfuscation callable %q (%s), often used to dynamically resolve os.system or eval at unpickle time.", fqn, reason),
			Recommendation: "Audit the full instruction stream with `modelwarden inspect` before trusting this artifact.",
		}, true
	}

	if ref.Module == "<dynamic>" || ref.Name == "<dynamic>" {
		return model.Finding{
			RuleID:         "MW-PKL-003",
			Title:          "Unresolved Dynamic STACK_GLOBAL Callable",
			Severity:       model.SeverityHigh,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("STACK_GLOBAL(%s.%s)", ref.Module, ref.Name),
			Description:    "A STACK_GLOBAL opcode resolves a callable whose module or symbol could not be statically determined from literal strings, a common anti-analysis technique.",
			Recommendation: "Treat dynamically constructed pickle imports as untrusted and inspect manually.",
		}, true
	}

	if !safeTorchAllowlist[fqn] && !strings.HasPrefix(ref.Module, "torch.") && !strings.HasPrefix(ref.Module, "numpy.") && ref.Module != "collections" {
		return model.Finding{
			RuleID:         "MW-PKL-007",
			Title:          fmt.Sprintf("Non-Standard Pickle Callable (%s)", fqn),
			Severity:       model.SeverityLow,
			Category:       model.CategoryDeserializationRCE,
			CWE:            "CWE-502",
			Location:       loc,
			Evidence:       fmt.Sprintf("%s %s", ref.Opcode, fqn),
			Description:    fmt.Sprintf("Pickle references callable %q outside the standard PyTorch/NumPy tensor reconstruction allowlist.", fqn),
			Recommendation: "Verify that this class/function is expected by your model loader or migrate to Safetensors.",
		}, true
	}

	return model.Finding{}, false
}

func annotateLastCallableFinding(findings []model.Finding, fqn, argSummary string) {
	if argSummary == "" {
		return
	}
	for i := len(findings) - 1; i >= 0; i-- {
		if strings.Contains(findings[i].Evidence, fqn) {
			findings[i].Evidence = fmt.Sprintf("%s -> REDUCE(%s)", findings[i].Evidence, truncatePreview(argSummary, 160))
			return
		}
	}
}

func valPreview(v stackVal) string {
	switch v.kind {
	case "str":
		return fmt.Sprintf("%q", truncatePreview(v.str, 80))
	case "callable":
		return v.mod + "." + v.name
	case "tuple":
		return "(" + strings.Join(v.items, ", ") + ")"
	default:
		return "<val>"
	}
}

func summarizeStackVals(vals []stackVal) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, valPreview(v))
	}
	return strings.Join(parts, ", ")
}
