package pickle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// Instruction represents a single decoded Python Pickle VM opcode.
type Instruction struct {
	Offset int    `json:"offset"`
	Opcode byte   `json:"opcode"`
	Name   string `json:"name"`
	Arg    string `json:"arg,omitempty"`
	Arg2   string `json:"arg2,omitempty"`
	IntArg int64  `json:"int_arg,omitempty"`
}

// Disassembly holds the decoded instruction stream and metadata from a Pickle payload.
type Disassembly struct {
	Protocol      int           `json:"protocol"`
	Instructions  []Instruction `json:"instructions"`
	TrailingBytes int           `json:"trailing_bytes"`
	Truncated     bool          `json:"truncated"`
	ParseWarning  string        `json:"parse_warning,omitempty"`
}

// MaxInstructions bounds disassembly to prevent CPU/memory DoS on crafted inputs.
const MaxInstructions = 500_000

// Disassemble decodes a Python Pickle bytecode stream (protocols 0-5) without executing anything.
func Disassemble(data []byte) Disassembly {
	res := Disassembly{Protocol: 0}
	pos := 0
	n := len(data)

	readLine := func() (string, bool) {
		idx := bytes.IndexByte(data[pos:], '\n')
		if idx < 0 {
			return "", false
		}
		line := string(data[pos : pos+idx])
		line = strings.TrimSuffix(line, "\r")
		pos += idx + 1
		return line, true
	}

	readBytes := func(count int) ([]byte, bool) {
		if count < 0 || count > n-pos {
			return nil, false
		}
		out := data[pos : pos+count]
		pos += count
		return out, true
	}

	for pos < n && len(res.Instructions) < MaxInstructions {
		offset := pos
		op := data[pos]
		pos++

		switch op {
		// Protocol & framing
		case 0x80: // PROTO
			b, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated PROTO at offset %d", offset)
				return res
			}
			res.Protocol = int(b[0])
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "PROTO", IntArg: int64(b[0]),
			})

		case 0x95: // FRAME (8-byte little-endian frame length)
			b, ok := readBytes(8)
			if !ok {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated FRAME at offset %d", offset)
				return res
			}
			frameLen := int64(binary.LittleEndian.Uint64(b))
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "FRAME", IntArg: frameLen,
			})

		case '.': // STOP
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "STOP",
			})
			res.TrailingBytes = n - pos
			return res

		// Callable resolution & execution opcodes
		case 'c': // GLOBAL: module\nname\n
			mod, ok1 := readLine()
			name, ok2 := readLine()
			if !ok1 || !ok2 {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated GLOBAL at offset %d", offset)
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "GLOBAL", Arg: mod, Arg2: name,
			})

		case 'i': // INST: module\nname\n (instantiates class with args since MARK)
			mod, ok1 := readLine()
			name, ok2 := readLine()
			if !ok1 || !ok2 {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated INST at offset %d", offset)
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "INST", Arg: mod, Arg2: name,
			})

		case 0x93: // STACK_GLOBAL
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "STACK_GLOBAL"})
		case 'R': // REDUCE
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "REDUCE"})
		case 'b': // BUILD
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BUILD"})
		case 'o': // OBJ
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "OBJ"})
		case 0x81: // NEWOBJ
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "NEWOBJ"})
		case 0x92: // NEWOBJ_EX
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "NEWOBJ_EX"})

		// Extension registry opcodes (can invoke arbitrary registered callables)
		case 0x82: // EXT1
			b, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "EXT1", IntArg: int64(b[0]),
			})
		case 0x83: // EXT2
			b, ok := readBytes(2)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "EXT2", IntArg: int64(binary.LittleEndian.Uint16(b)),
			})
		case 0x84: // EXT4
			b, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "EXT4", IntArg: int64(int32(binary.LittleEndian.Uint32(b))),
			})

		// String / Unicode / Bytes literals
		case 0x8c: // SHORT_BINUNICODE
			lb, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			s, ok := readBytes(int(lb[0]))
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "SHORT_BINUNICODE", Arg: string(s),
			})

		case 'X': // BINUNICODE (4-byte length)
			lb, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated BINUNICODE length at offset %d", offset)
				return res
			}
			uLen := uint64(binary.LittleEndian.Uint32(lb))
			if uLen > uint64(n-pos) {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("BINUNICODE length %d exceeds remaining %d bytes at offset %d", uLen, n-pos, offset)
				return res
			}
			s, _ := readBytes(int(uLen))
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "BINUNICODE", Arg: truncatePreview(string(s), 256),
			})

		case 0x8d: // BINUNICODE8 (8-byte length)
			lb, ok := readBytes(8)
			if !ok {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated BINUNICODE8 length at offset %d", offset)
				return res
			}
			uLen := binary.LittleEndian.Uint64(lb)
			if uLen > uint64(n-pos) {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("BINUNICODE8 length %d exceeds remaining %d bytes at offset %d", uLen, n-pos, offset)
				return res
			}
			s, _ := readBytes(int(uLen))
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "BINUNICODE8", Arg: truncatePreview(string(s), 256),
			})

		case 'U': // SHORT_BINSTRING
			lb, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			s, ok := readBytes(int(lb[0]))
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "SHORT_BINSTRING", Arg: string(s),
			})

		case 'T': // BINSTRING (4-byte signed length)
			lb, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			slen := int(int32(binary.LittleEndian.Uint32(lb)))
			s, ok := readBytes(slen)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "BINSTRING", Arg: truncatePreview(string(s), 256),
			})

		case 'S': // STRING (quoted line)
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "STRING", Arg: unquotePickleString(line),
			})

		case 'V': // UNICODE (line)
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "UNICODE", Arg: line,
			})

		case 'C': // SHORT_BINBYTES
			lb, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			s, ok := readBytes(int(lb[0]))
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "SHORT_BINBYTES", Arg: truncatePreview(string(s), 128), IntArg: int64(len(s)),
			})

		case 'B': // BINBYTES (4-byte length)
			lb, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			slen := int(binary.LittleEndian.Uint32(lb))
			s, ok := readBytes(slen)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: "BINBYTES", Arg: truncatePreview(string(s), 128), IntArg: int64(len(s)),
			})

		case 0x8e, 0x96: // BINBYTES8, BYTEARRAY8
			name := "BINBYTES8"
			if op == 0x96 {
				name = "BYTEARRAY8"
			}
			lb, ok := readBytes(8)
			if !ok {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("truncated %s length at offset %d", name, offset)
				return res
			}
			uLen := binary.LittleEndian.Uint64(lb)
			if uLen > uint64(n-pos) {
				res.Truncated = true
				res.ParseWarning = fmt.Sprintf("%s length %d exceeds remaining %d bytes at offset %d", name, uLen, n-pos, offset)
				return res
			}
			pos += int(uLen)
			res.Instructions = append(res.Instructions, Instruction{
				Offset: offset, Opcode: op, Name: name, IntArg: int64(uLen),
			})

		// Memo operations
		case 0x94: // MEMOIZE
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "MEMOIZE"})
		case 'q': // BINPUT
			b, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BINPUT", IntArg: int64(b[0])})
		case 'r': // LONG_BINPUT
			b, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "LONG_BINPUT", IntArg: int64(binary.LittleEndian.Uint32(b))})
		case 'p': // PUT
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			idx, _ := strconv.ParseInt(line, 10, 64)
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "PUT", IntArg: idx})
		case 'h': // BINGET
			b, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BINGET", IntArg: int64(b[0])})
		case 'j': // LONG_BINGET
			b, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "LONG_BINGET", IntArg: int64(binary.LittleEndian.Uint32(b))})
		case 'g': // GET
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			idx, _ := strconv.ParseInt(line, 10, 64)
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "GET", IntArg: idx})

		// Numeric & primitive literals
		case 'K': // BININT1
			b, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BININT1", IntArg: int64(b[0])})
		case 'M': // BININT2
			b, ok := readBytes(2)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BININT2", IntArg: int64(binary.LittleEndian.Uint16(b))})
		case 'J': // BININT
			b, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BININT", IntArg: int64(int32(binary.LittleEndian.Uint32(b)))})
		case 'I', 'L', 'F': // INT, LONG, FLOAT (newline-terminated)
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			names := map[byte]string{'I': "INT", 'L': "LONG", 'F': "FLOAT"}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: names[op], Arg: line})
		case 'G': // BINFLOAT (8 bytes)
			if _, ok := readBytes(8); !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BINFLOAT"})
		case 0x8a: // LONG1
			lb, ok := readBytes(1)
			if !ok {
				res.Truncated = true
				return res
			}
			if _, ok := readBytes(int(lb[0])); !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "LONG1", IntArg: int64(lb[0])})
		case 0x8b: // LONG4
			lb, ok := readBytes(4)
			if !ok {
				res.Truncated = true
				return res
			}
			llen := int(int32(binary.LittleEndian.Uint32(lb)))
			if _, ok := readBytes(llen); !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "LONG4", IntArg: int64(llen)})

		// Persistent IDs
		case 'P': // PERSID
			line, ok := readLine()
			if !ok {
				res.Truncated = true
				return res
			}
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "PERSID", Arg: line})
		case 'Q': // BINPERSID
			res.Instructions = append(res.Instructions, Instruction{Offset: offset, Opcode: op, Name: "BINPERSID"})

		// Zero-arg stack/container opcodes
		default:
			if name, ok := zeroArgOpcodeNames[op]; ok {
				res.Instructions = append(res.Instructions, Instruction{
					Offset: offset, Opcode: op, Name: name,
				})
			} else {
				res.ParseWarning = fmt.Sprintf("unknown pickle opcode 0x%02x at offset %d", op, offset)
				res.Instructions = append(res.Instructions, Instruction{
					Offset: offset, Opcode: op, Name: fmt.Sprintf("UNKNOWN_0x%02X", op),
				})
				return res
			}
		}
	}

	if len(res.Instructions) >= MaxInstructions {
		res.ParseWarning = "instruction limit reached during disassembly"
	} else {
		res.Truncated = true
		res.ParseWarning = "pickle stream ended without STOP opcode"
	}
	return res
}

var zeroArgOpcodeNames = map[byte]string{
	'(':  "MARK",
	'0':  "POP",
	'1':  "POP_MARK",
	'2':  "DUP",
	'N':  "NONE",
	0x88: "NEWTRUE",
	0x89: "NEWFALSE",
	't':  "TUPLE",
	')':  "EMPTY_TUPLE",
	0x85: "TUPLE1",
	0x86: "TUPLE2",
	0x87: "TUPLE3",
	']':  "EMPTY_LIST",
	'l':  "LIST",
	'a':  "APPEND",
	'e':  "APPENDS",
	'}':  "EMPTY_DICT",
	'd':  "DICT",
	's':  "SETITEM",
	'u':  "SETITEMS",
	0x8f: "EMPTY_SET",
	0x90: "ADDITEMS",
	0x91: "FROZENSET",
	0x97: "NEXT_BUFFER",
	0x98: "READONLY_BUFFER",
}

func unquotePickleString(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func truncatePreview(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
