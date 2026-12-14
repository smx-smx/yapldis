using System.Buffers.Binary;
using System.Text;

namespace YaplDis.Yapl;

public sealed class YaplFile
{
    public const int HeaderSize = 16;
    public const uint MagicValue = 0x5961706C; // "Yapl"
    public const int MaxLocalIndex = 4095;

    public string? FilePath { get; }
    public YaplFileType FileType { get; }
    public IReadOnlyList<string> StringPool { get; }
    public IReadOnlyList<YaplFunction> Functions { get; }
    public int CodeOffset { get; }
    public ReadOnlyMemory<byte> CodeSection { get; }

    private readonly Dictionary<string, YaplFunction> _functionsByName;

    private YaplFile(
        string? filePath,
        YaplFileType fileType,
        string[] stringPool,
        YaplFunction[] functions,
        int codeOffset,
        byte[] codeSection)
    {
        FilePath = filePath;
        FileType = fileType;
        StringPool = stringPool;
        Functions = functions;
        CodeOffset = codeOffset;
        CodeSection = codeSection;

        _functionsByName = new Dictionary<string, YaplFunction>(functions.Length, StringComparer.Ordinal);
        foreach (var fn in functions)
        {
            _functionsByName[fn.Name] = fn;
        }
    }

    public static YaplFile Load(string filePath)
    {
        var data = File.ReadAllBytes(filePath);
        return Parse(data, filePath);
    }

    public static YaplFile Parse(ReadOnlySpan<byte> data, string? filePath = null)
    {
        if (data.Length < HeaderSize)
        {
            throw new InvalidDataException($"File too small for YAPL header ({data.Length} bytes).");
        }

        uint magic = BinaryPrimitives.ReadUInt32BigEndian(data[0..4]);
        if (magic != MagicValue)
        {
            throw new InvalidDataException($"Invalid YAPL magic: 0x{magic:X8}.");
        }

        uint rawType = BinaryPrimitives.ReadUInt32BigEndian(data[4..8]);
        if (rawType > 1)
        {
            throw new InvalidDataException($"Unsupported YAPL file type: {rawType}.");
        }
        var fileType = (YaplFileType)rawType;

        uint numStrings = BinaryPrimitives.ReadUInt32BigEndian(data[8..12]);
        uint numFunctions = BinaryPrimitives.ReadUInt32BigEndian(data[12..16]);

        if (fileType == YaplFileType.Tpl && numFunctions != 0)
        {
            throw new InvalidDataException($"TPL file must have 0 functions, found {numFunctions}.");
        }

        int pos = HeaderSize;

        var stringPool = new string[numStrings];
        for (uint i = 0; i < numStrings; i++)
        {
            stringPool[i] = ReadCString(data, ref pos);
        }

        var rawFuncs = new (string Name, int Offset)[numFunctions];
        for (uint i = 0; i < numFunctions; i++)
        {
            string name = ReadCString(data, ref pos);
            if (pos + 4 > data.Length)
            {
                throw new InvalidDataException($"Unexpected EOF reading offset for function '{name}'.");
            }

            uint offset = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos, 4));
            pos += 4;
            rawFuncs[i] = (name, checked((int)offset));
        }

        int codeOffset = pos;
        byte[] codeSection = data[codeOffset..].ToArray();

        var functions = new YaplFunction[numFunctions];
        for (int i = 0; i < rawFuncs.Length; i++)
        {
            int start = rawFuncs[i].Offset;
            int end = i + 1 < rawFuncs.Length ? rawFuncs[i + 1].Offset : codeSection.Length;
            if (start < 0 || end < start || end > codeSection.Length)
            {
                throw new InvalidDataException(
                    $"Invalid code range [{start}, {end}) for function '{rawFuncs[i].Name}' (code size {codeSection.Length}).");
            }

            functions[i] = new YaplFunction(rawFuncs[i].Name, start, end - start);
        }

        return new YaplFile(filePath, fileType, stringPool, functions, codeOffset, codeSection);
    }

    public bool TryGetFunction(string name, out YaplFunction? function) =>
        _functionsByName.TryGetValue(name, out function);

    public IReadOnlyList<YaplInstruction> DecodeTpl()
    {
        if (FileType != YaplFileType.Tpl)
        {
            throw new InvalidOperationException($"Cannot decode TPL body on a {FileType} file.");
        }

        return DecodeRange(0, CodeSection.Length);
    }

    public IReadOnlyList<YaplInstruction> DecodeFunction(string name)
    {
        if (!_functionsByName.TryGetValue(name, out var fn))
        {
            throw new ArgumentException($"Function '{name}' not found.", nameof(name));
        }

        return DecodeFunction(fn);
    }

    public IReadOnlyList<YaplInstruction> DecodeFunction(YaplFunction function) =>
        DecodeRange(function.CodeOffset, function.CodeLength);

    public IReadOnlyList<YaplInstruction> DecodeRange(int startOffset, int length)
    {
        if (length <= 0)
        {
            return Array.Empty<YaplInstruction>();
        }

        ReadOnlySpan<byte> buf = CodeSection.Span.Slice(startOffset, length);
        var instructions = new List<YaplInstruction>();

        int i = 0;
        while (i < buf.Length)
        {
            int pc = startOffset + i;
            byte insnByte = buf[i++];
            int rawOp = insnByte & 0x3F;
            if (rawOp > YaplOpInfo.MaxOpcode)
            {
                throw new InvalidDataException($"Invalid opcode 0x{rawOp:X2} ({rawOp}) at PC {pc}.");
            }

            int operandSize = ((insnByte >> 6) & 3) switch
            {
                0 => 0,
                1 => 1,
                2 => 2,
                _ => 4,
            };

            if (i + operandSize > buf.Length)
            {
                throw new InvalidDataException(
                    $"Truncated operand for {(YaplOp)rawOp} at PC {pc} (need {operandSize} bytes, have {buf.Length - i}).");
            }

            uint operand = operandSize switch
            {
                0 => 0u,
                1 => buf[i],
                2 => BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(i, 2)),
                4 => BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(i, 4)),
                _ => throw new InvalidOperationException(),
            };
            i += operandSize;

            var op = (YaplOp)rawOp;
            ValidateOperand(op, operand, pc);
            instructions.Add(new YaplInstruction(pc, 1 + operandSize, op, operand));
        }

        return instructions;
    }

    private void ValidateOperand(YaplOp op, uint operand, int pc)
    {
        var descriptor = YaplOpInfo.Get(op);
        switch (descriptor.OperandType)
        {
            case YaplOperandType.StringIndex:
                if (operand >= (uint)StringPool.Count)
                {
                    throw new InvalidDataException(
                        $"String pool index {operand} out of range ({StringPool.Count}) for {op} at PC {pc}.");
                }
                break;

            case YaplOperandType.LocalIndex:
                if (operand > MaxLocalIndex)
                {
                    throw new InvalidDataException(
                        $"Local index {operand} exceeds VM limit ({MaxLocalIndex}) for {op} at PC {pc}.");
                }
                break;

            case YaplOperandType.CodeOffset:
                if (operand >= (uint)CodeSection.Length)
                {
                    throw new InvalidDataException(
                        $"Branch target {operand} out of range ({CodeSection.Length}) for {op} at PC {pc}.");
                }
                break;
        }
    }

    private static string ReadCString(ReadOnlySpan<byte> data, ref int pos)
    {
        if (pos >= data.Length)
        {
            throw new InvalidDataException("Unexpected EOF while reading NUL-terminated string.");
        }

        int relNull = data[pos..].IndexOf((byte)0);
        if (relNull < 0)
        {
            throw new InvalidDataException("Unterminated string in YAPL binary.");
        }

        string value = Encoding.UTF8.GetString(data.Slice(pos, relNull));
        pos += relNull + 1;
        return value;
    }
}
