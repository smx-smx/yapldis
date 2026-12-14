using System.Text;
using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public sealed record YaplEmitOptions(
    bool TplHtmlMode = false,
    Func<string, string?>? ResolveLocalization = null);

public static class YaplEmitter
{
    public static void Emit(DecompiledFile file, TextWriter output, YaplEmitOptions? options = null)
    {
        options ??= new YaplEmitOptions();

        if (file.SourceFile.FileType == YaplFileType.Tpl && options.TplHtmlMode && file.Functions.Count == 1)
        {
            EmitTplHtml(file.Functions[0], output, options);
            return;
        }

        for (int i = 0; i < file.Functions.Count; i++)
        {
            if (i > 0)
            {
                output.Write('\n');
            }

            EmitFunction(file.Functions[i], file.SourceFile.FileType == YaplFileType.Tpl, output, options);
        }
    }

    public static void EmitFunction(
        DecompiledFunction function,
        bool isTpl,
        TextWriter output,
        YaplEmitOptions? options = null)
    {
        options ??= new YaplEmitOptions();

        if (isTpl)
        {
            output.Write($"// Template: {function.Name}\n");
            EmitStmtList(function.Body, output, indent: 0, options);
            return;
        }

        var paramList = new StringBuilder();
        for (int i = 0; i < function.ParamCount; i++)
        {
            if (i > 0) paramList.Append(", ");
            paramList.Append($"arg{i}");
        }

        output.Write($"function {function.Name}({paramList}) {{\n");
        EmitStmtList(function.Body, output, indent: 1, options);
        output.Write("}\n");
    }

    private static void EmitTplHtml(DecompiledFunction tpl, TextWriter output, YaplEmitOptions options)
    {
        bool inCode = false;

        void EnsureCode(bool wantCode)
        {
            if (wantCode == inCode) return;
            if (wantCode)
            {
                output.Write("<?yapl\n");
            }
            else
            {
                output.Write("?>");
            }
            inCode = wantCode;
        }

        foreach (var stmt in tpl.Body)
        {
            if (stmt is ExprStmt { Expression: CallExpr { Target: "str:print", Arguments: var args } })
            {
                if (args.Count == 1 && args[0] is StringLiteralExpr rawHtml)
                {
                    EnsureCode(false);
                    output.Write(rawHtml.Value);
                    continue;
                }

                if (!inCode && args.Count == 1)
                {
                    output.Write("<?= ");
                    output.Write(FormatExpr(args[0], 0, options));
                    output.Write(" ?>");
                    continue;
                }
            }

            EnsureCode(true);
            EmitStmt(stmt, output, indent: 0, options);
        }

        if (inCode)
        {
            output.Write("?>\n");
        }
    }

    private static void EmitStmtList(IReadOnlyList<Stmt> stmts, TextWriter output, int indent, YaplEmitOptions options)
    {
        foreach (var stmt in stmts)
        {
            EmitStmt(stmt, output, indent, options);
        }
    }

    private static void EmitStmt(Stmt stmt, TextWriter output, int indent, YaplEmitOptions options)
    {
        switch (stmt)
        {
            case AssignStmt a:
                WriteIndent(output, indent);
                output.Write($"{FormatExpr(a.Target, 0, options)} = {FormatExpr(a.Value, 0, options)};\n");
                break;

            case IncrementStmt inc:
                WriteIndent(output, indent);
                output.Write($"v{inc.LocalIndex}++;\n");
                break;

            case ExprStmt e:
                WriteIndent(output, indent);
                output.Write($"{FormatExpr(e.Expression, 0, options)};\n");
                break;

            case ReturnStmt r:
                WriteIndent(output, indent);
                if (r.Value is null)
                {
                    output.Write("return;\n");
                }
                else
                {
                    output.Write($"return {FormatExpr(r.Value, 0, options)};\n");
                }
                break;

            case HaltStmt:
                WriteIndent(output, indent);
                output.Write("halt;\n");
                break;

            case BreakStmt:
                WriteIndent(output, indent);
                output.Write("break;\n");
                break;

            case ContinueStmt:
                WriteIndent(output, indent);
                output.Write("continue;\n");
                break;

            case LabelStmt lbl:
                WriteIndent(output, Math.Max(0, indent - 1));
                output.Write($"L_{lbl.Pc}:\n");
                break;

            case GotoStmt g:
                WriteIndent(output, indent);
                output.Write($"goto L_{g.TargetPc};\n");
                break;

            case CondGotoStmt cg:
                WriteIndent(output, indent);
                output.Write($"if ({FormatExpr(cg.Condition, 0, options)}) goto L_{cg.TargetPc};\n");
                break;

            case IfStmt ifs:
                EmitIf(ifs, output, indent, isElseIf: false, options);
                break;

            case WhileStmt w:
                WriteIndent(output, indent);
                output.Write($"while ({FormatExpr(w.Condition, 0, options)}) {{\n");
                EmitStmtList(w.Body, output, indent + 1, options);
                WriteIndent(output, indent);
                output.Write("}\n");
                break;

            case ForStmt f:
                WriteIndent(output, indent);
                string initStr = f.Init is null ? "" : FormatInlineStmt(f.Init, options);
                string condStr = FormatExpr(f.Condition, 0, options);
                string stepStr = f.Step is null ? "" : FormatInlineStmt(f.Step, options);
                output.Write($"for ({initStr}; {condStr}; {stepStr}) {{\n");
                EmitStmtList(f.Body, output, indent + 1, options);
                WriteIndent(output, indent);
                output.Write("}\n");
                break;

            case SwitchStmt sw:
                WriteIndent(output, indent);
                output.Write($"switch ({FormatExpr(sw.Subject, 0, options)}) {{\n");
                foreach (var c in sw.Cases)
                {
                    foreach (var val in c.Values)
                    {
                        WriteIndent(output, indent + 1);
                        output.Write($"case {FormatExpr(val, 0, options)}:\n");
                    }
                    EmitStmtList(c.Body, output, indent + 2, options);
                    if (!EndsWithControlTransfer(c.Body))
                    {
                        WriteIndent(output, indent + 2);
                        output.Write("break;\n");
                    }
                }
                if (sw.DefaultBody is not null)
                {
                    WriteIndent(output, indent + 1);
                    output.Write("default:\n");
                    EmitStmtList(sw.DefaultBody, output, indent + 2, options);
                }
                WriteIndent(output, indent);
                output.Write("}\n");
                break;
        }
    }

    private static void EmitIf(IfStmt ifs, TextWriter output, int indent, bool isElseIf, YaplEmitOptions options)
    {
        if (!isElseIf)
        {
            WriteIndent(output, indent);
        }

        output.Write($"if ({FormatExpr(ifs.Condition, 0, options)}) {{\n");
        EmitStmtList(ifs.ThenBody, output, indent + 1, options);

        if (ifs.ElseBody.Count == 0)
        {
            WriteIndent(output, indent);
            output.Write("}\n");
        }
        else if (ifs.ElseBody.Count == 1 && ifs.ElseBody[0] is IfStmt nestedIf)
        {
            WriteIndent(output, indent);
            output.Write("} else ");
            EmitIf(nestedIf, output, indent, isElseIf: true, options);
        }
        else
        {
            WriteIndent(output, indent);
            output.Write("} else {\n");
            EmitStmtList(ifs.ElseBody, output, indent + 1, options);
            WriteIndent(output, indent);
            output.Write("}\n");
        }
    }

    private static string FormatInlineStmt(Stmt stmt, YaplEmitOptions options) => stmt switch
    {
        AssignStmt a => $"{FormatExpr(a.Target, 0, options)} = {FormatExpr(a.Value, 0, options)}",
        IncrementStmt inc => $"v{inc.LocalIndex}++",
        ExprStmt e => FormatExpr(e.Expression, 0, options),
        _ => stmt.ToString() ?? "",
    };

    private static string FormatExpr(Expr expr, int parentPrec, YaplEmitOptions options)
    {
        int prec = GetPrecedence(expr);
        string text = expr switch
        {
            IntLiteralExpr i => i.Value.ToString(),
            StringLiteralExpr s => $"\"{YaplDisassembler.EscapeString(s.Value)}\"",
            LocalVarExpr l => $"v{l.Index}",
            ArgVarExpr a => $"arg{a.Index}",
            GlobalVarExpr g => g.Name,
            DynamicVarExpr d => $"$(v{d.LocalIndex})",
            IndexExpr ix => $"{FormatExpr(ix.Target, 12, options)}[{FormatExpr(ix.Index, 0, options)}]",
            KeyOfExpr k => $"key({FormatExpr(k.Target, 0, options)})",
            UnaryExpr u => $"{FormatUnaryOp(u.Op)}{FormatExpr(u.Operand, prec, options)}",
            BinaryExpr b => FormatBinary(b, prec, options),
            CallExpr c => FormatCall(c, options),
            DynamicCallExpr dc => $"({FormatExpr(dc.Target, 0, options)})({string.Join(", ", dc.Arguments.Select(a => FormatExpr(a, 0, options)))})",
            AssignExpr ae => $"{FormatExpr(ae.Target, 0, options)} = {FormatExpr(ae.Value, prec, options)}",
            TernaryExpr te => $"{FormatExpr(te.Condition, prec + 1, options)} ? {FormatExpr(te.ThenExpr, prec, options)} : {FormatExpr(te.ElseExpr, prec, options)}",
            _ => expr.ToString() ?? "",
        };

        return prec < parentPrec ? $"({text})" : text;
    }

    private static string FormatCall(CallExpr call, YaplEmitOptions options)
    {
        string args = string.Join(", ", call.Arguments.Select(a => FormatExpr(a, 0, options)));
        string rendered = $"{call.Target}({args})";

        if (options.ResolveLocalization is not null &&
            call.Target == "str:get" &&
            call.Arguments.Count >= 1 &&
            call.Arguments[0] is StringLiteralExpr keyLit)
        {
            string? resolved = options.ResolveLocalization(keyLit.Value);
            if (resolved is not null)
            {
                string escaped = YaplDisassembler.EscapeString(resolved);
                if (escaped.Length > 60)
                {
                    escaped = escaped[..57] + "...";
                }
                rendered += $" /* \"{escaped}\" */";
            }
        }

        return rendered;
    }

    private static string FormatBinary(BinaryExpr b, int prec, YaplEmitOptions options)
    {
        string left = FormatExpr(b.Left, prec, options);
        string right = FormatExpr(b.Right, prec + 1, options);
        return $"{left} {FormatBinaryOp(b.Op)} {right}";
    }

    private static int GetPrecedence(Expr expr) => expr switch
    {
        AssignExpr => 1,
        TernaryExpr => 2,
        BinaryExpr { Op: BinaryOp.LogicalOr } => 3,
        BinaryExpr { Op: BinaryOp.LogicalAnd } => 4,
        BinaryExpr { Op: BinaryOp.BitOr } => 5,
        BinaryExpr { Op: BinaryOp.BitAnd } => 6,
        BinaryExpr { Op: BinaryOp.Eq or BinaryOp.Ne } => 7,
        BinaryExpr { Op: BinaryOp.Lt or BinaryOp.Le or BinaryOp.Gt or BinaryOp.Ge } => 8,
        BinaryExpr { Op: BinaryOp.Add or BinaryOp.Sub } => 9,
        BinaryExpr { Op: BinaryOp.Mul or BinaryOp.Div or BinaryOp.Mod } => 10,
        UnaryExpr => 11,
        _ => 12,
    };

    private static string FormatUnaryOp(UnaryOp op) => op switch
    {
        UnaryOp.LogicalNot => "!",
        UnaryOp.BitwiseNot => "~",
        UnaryOp.Negate => "-",
        _ => "?",
    };

    private static string FormatBinaryOp(BinaryOp op) => op switch
    {
        BinaryOp.Add => "+",
        BinaryOp.Sub => "-",
        BinaryOp.Mul => "*",
        BinaryOp.Div => "/",
        BinaryOp.Mod => "%",
        BinaryOp.BitAnd => "&",
        BinaryOp.BitOr => "|",
        BinaryOp.LogicalAnd => "&&",
        BinaryOp.LogicalOr => "||",
        BinaryOp.Eq => "==",
        BinaryOp.Ne => "!=",
        BinaryOp.Gt => ">",
        BinaryOp.Ge => ">=",
        BinaryOp.Lt => "<",
        BinaryOp.Le => "<=",
        _ => "?",
    };

    private static bool EndsWithControlTransfer(IReadOnlyList<Stmt> body) =>
        body.Count > 0 && body[^1] is ReturnStmt or BreakStmt or ContinueStmt or GotoStmt or HaltStmt;

    private static void WriteIndent(TextWriter output, int indent)
    {
        for (int i = 0; i < indent; i++)
        {
            output.Write("    ");
        }
    }
}
