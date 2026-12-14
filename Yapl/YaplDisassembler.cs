using System.Text;

namespace YaplDis.Yapl;

public static class YaplDisassembler
{
    public static void DisassembleAll(YaplFile file, TextWriter output)
    {
        switch (file.FileType)
        {
            case YaplFileType.Tpl:
                output.Write("== TPL disassembly\n");
                WriteInstructions(file, file.DecodeTpl(), output);
                break;

            case YaplFileType.Yapl:
                foreach (var fn in file.Functions)
                {
                    output.Write($"== disassembly for '{fn.Name}' ==\n");
                    WriteInstructions(file, file.DecodeFunction(fn), output);
                }
                break;

            default:
                throw new ArgumentException($"Unsupported YAPL file type: {file.FileType}.");
        }
    }

    public static void DisassembleFunction(YaplFile file, string functionName, TextWriter output)
    {
        output.Write($"== disassembly for '{functionName}' ==\n");
        WriteInstructions(file, file.DecodeFunction(functionName), output);
    }

    public static void WriteInstructions(
        YaplFile file,
        IReadOnlyList<YaplInstruction> instructions,
        TextWriter output)
    {
        foreach (var insn in instructions)
        {
            output.Write($"{insn.Pc}: ");
            output.Write(FormatInstruction(file, insn));
            output.Write('\n');
        }
    }

    public static string FormatInstruction(YaplFile file, YaplInstruction insn)
    {
        uint arg = insn.Operand;
        return insn.Op switch
        {
            YaplOp.LDCI => $"LDCI #{arg}",
            YaplOp.LDCS => $"LDCS [{arg}] // \"{EscapeString(file.StringPool[(int)arg])}\"",
            YaplOp.LDL => $"LDL [{arg}]",
            YaplOp.LDG => $"LDG [{arg}] // \"{EscapeString(file.StringPool[(int)arg])}\"",
            YaplOp.LDA => $"LDA [{arg}]",
            YaplOp.ADL => $"ADL [{arg}]",
            YaplOp.ADG => $"ADG [{arg}] // \"{EscapeString(file.StringPool[(int)arg])}\"",
            YaplOp.ADA => $"ADA [{arg}]",
            YaplOp.AAE => "AAE",
            YaplOp.AAEW => "AAEW",
            YaplOp.AME => "AME",
            YaplOp.AMEW => "AMEW",
            YaplOp.LDI => "LDI",
            YaplOp.LDN => $"LDN [{arg}]",
            YaplOp.LDK => "LDK",
            YaplOp.STO => "STO",
            YaplOp.STK => "STK",
            YaplOp.POP => "POP",
            YaplOp.J => $"J #{arg}",
            YaplOp.BZ => $"BZ #{arg}",
            YaplOp.BNE => $"BNE #{arg}",
            YaplOp.CALL => $"CALL {file.StringPool[(int)arg]}",
            YaplOp.RET => "RET",
            YaplOp.MBP => "MBP",
            YaplOp.HALT => "HALT",
            YaplOp.ADD => "ADD",
            YaplOp.SUB => "SUB",
            YaplOp.MUL => "MUL",
            YaplOp.DIV => "DIV",
            YaplOp.MOD => "MOD",
            YaplOp.INCL => $"INCL [{arg}]",
            YaplOp.BAND => "BAND",
            YaplOp.BOR => "BOR",
            YaplOp.BNOT => "BNOT",
            YaplOp.LAND => "LAND",
            YaplOp.LOR => "LOR",
            YaplOp.LNOT => "LNOT",
            YaplOp.CEQ => "CEQ",
            YaplOp.CNE => "CNE",
            YaplOp.CGT => "CGT",
            YaplOp.CGE => "CGE",
            YaplOp.CLT => "CLT",
            YaplOp.CLE => "CLE",
            YaplOp.STR_PRI => "STR_PRI // CALL str:print",
            YaplOp.STR_GET => "STR_GET // CALL str:get",
            YaplOp.TPL_SRC => "TPL_SRC // CALL tpl:source",
            YaplOp.TPL_READ => "TPL_READ // CALL tpl:read",
            YaplOp.CALLD => "CALLD",
            _ => throw new InvalidDataException($"Unhandled opcode {insn.Op}."),
        };
    }

    public static string EscapeString(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7F)
                    {
                        sb.Append($"\\x{(int)c:x2}");
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        return sb.ToString();
    }
}
