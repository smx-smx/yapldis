using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public sealed class StackLifter
{
    private sealed record FrameMarkerExpr : Expr;
    private static readonly FrameMarkerExpr FrameMarker = new();

    private readonly YaplFile _file;
    private readonly YaplCfg _cfg;

    public StackLifter(YaplFile file, YaplCfg cfg)
    {
        _file = file;
        _cfg = cfg;
    }

    public void LiftAll()
    {
        for (int b = 0; b < _cfg.Blocks.Count; b++)
        {
            var block = _cfg.Blocks[b];
            if (block.IsAbsorbed)
            {
                continue;
            }

            LiftBlockChain(block);
        }
    }

    private void LiftBlockChain(BasicBlock root)
    {
        var stack = new List<Expr>();
        var current = root;

        while (true)
        {
            var insns = current.Instructions;
            for (int i = 0; i < insns.Count; i++)
            {
                var insn = insns[i];
                YaplOp? nextOp = i + 1 < insns.Count ? insns[i + 1].Op : null;

                switch (insn.Op)
                {
                    case YaplOp.LDCI:
                        stack.Add(new IntLiteralExpr(insn.Operand));
                        break;

                    case YaplOp.LDCS:
                        stack.Add(new StringLiteralExpr(_file.StringPool[(int)insn.Operand]));
                        break;

                    case YaplOp.LDL:
                        stack.Add(new LocalVarExpr((int)insn.Operand));
                        break;

                    case YaplOp.LDG:
                        stack.Add(new GlobalVarExpr(_file.StringPool[(int)insn.Operand]));
                        break;

                    case YaplOp.LDA:
                        stack.Add(new ArgVarExpr((int)insn.Operand));
                        break;

                    case YaplOp.ADL:
                        stack.Add(new LocalVarExpr((int)insn.Operand));
                        break;

                    case YaplOp.ADG:
                        stack.Add(new GlobalVarExpr(_file.StringPool[(int)insn.Operand]));
                        break;

                    case YaplOp.ADA:
                        stack.Add(new ArgVarExpr((int)insn.Operand));
                        break;

                    case YaplOp.LDN:
                        stack.Add(new DynamicVarExpr((int)insn.Operand));
                        break;

                    case YaplOp.AAE:
                    case YaplOp.AAEW:
                    {
                        var target = PopOrPlaceholder(stack);
                        var index = PopOrPlaceholder(stack);
                        stack.Add(new IndexExpr(target, index, IsMap: false, CreateOnWrite: insn.Op == YaplOp.AAEW));
                        break;
                    }

                    case YaplOp.AME:
                    case YaplOp.AMEW:
                    {
                        var target = PopOrPlaceholder(stack);
                        var key = PopOrPlaceholder(stack);
                        stack.Add(new IndexExpr(target, key, IsMap: true, CreateOnWrite: insn.Op == YaplOp.AMEW));
                        break;
                    }

                    case YaplOp.LDI:
                        // Dereference of var/node reference is implicit in high-level YAPL syntax.
                        if (stack.Count == 0)
                        {
                            stack.Add(new StringLiteralExpr(""));
                        }
                        break;

                    case YaplOp.LDK:
                    {
                        var target = PopOrPlaceholder(stack);
                        stack.Add(new KeyOfExpr(target));
                        break;
                    }

                    case YaplOp.STO:
                    {
                        var location = PopOrPlaceholder(stack);
                        var value = PopOrPlaceholder(stack);
                        root.Statements.Add(new AssignStmt(location, value));
                        break;
                    }

                    case YaplOp.STK:
                    {
                        var location = PopOrPlaceholder(stack);
                        var value = PopOrPlaceholder(stack);
                        if (nextOp == YaplOp.POP)
                        {
                            root.Statements.Add(new AssignStmt(location, value));
                            i++;
                        }
                        else
                        {
                            stack.Add(new AssignExpr(location, value));
                        }
                        break;
                    }

                    case YaplOp.POP:
                    {
                        if (stack.Count > 0)
                        {
                            var expr = PopOrPlaceholder(stack);
                            if (IsMeaningfulExprStmt(expr))
                            {
                                root.Statements.Add(new ExprStmt(expr));
                            }
                        }
                        break;
                    }

                    case YaplOp.MBP:
                        stack.Add(FrameMarker);
                        break;

                    case YaplOp.CALL:
                    {
                        string target = _file.StringPool[(int)insn.Operand];
                        var args = PopCallArgs(stack);
                        var call = new CallExpr(target, args);
                        PushCallResult(root, stack, call, isStatementOutputCall: false, nextOp);
                        break;
                    }

                    case YaplOp.CALLD:
                    {
                        var targetExpr = PopOrPlaceholder(stack);
                        var args = PopCallArgs(stack);
                        var call = new DynamicCallExpr(targetExpr, args);
                        PushCallResult(root, stack, call, isStatementOutputCall: false, nextOp);
                        break;
                    }

                    case YaplOp.STR_PRI:
                    {
                        var args = PopCallArgs(stack);
                        var call = new CallExpr("str:print", args);
                        PushCallResult(root, stack, call, isStatementOutputCall: true, nextOp);
                        break;
                    }

                    case YaplOp.STR_GET:
                    {
                        var args = PopCallArgs(stack);
                        var call = new CallExpr("str:get", args);
                        PushCallResult(root, stack, call, isStatementOutputCall: false, nextOp);
                        break;
                    }

                    case YaplOp.TPL_SRC:
                    {
                        var args = PopCallArgs(stack);
                        var call = new CallExpr("tpl:source", args);
                        PushCallResult(root, stack, call, isStatementOutputCall: true, nextOp);
                        break;
                    }

                    case YaplOp.TPL_READ:
                    {
                        var args = PopCallArgs(stack);
                        var call = new CallExpr("tpl:read", args);
                        PushCallResult(root, stack, call, isStatementOutputCall: false, nextOp);
                        break;
                    }

                    case YaplOp.INCL:
                        root.Statements.Add(new IncrementStmt((int)insn.Operand));
                        break;

                    case YaplOp.ADD:
                        PushBinary(stack, BinaryOp.Add);
                        break;

                    case YaplOp.SUB:
                    {
                        var right = PopOrPlaceholder(stack);
                        var left = PopOrPlaceholder(stack);
                        if (left is IntLiteralExpr { Value: 0 })
                        {
                            if (right is IntLiteralExpr intLit)
                            {
                                stack.Add(new IntLiteralExpr(-intLit.Value));
                            }
                            else
                            {
                                stack.Add(new UnaryExpr(UnaryOp.Negate, right));
                            }
                        }
                        else
                        {
                            stack.Add(new BinaryExpr(BinaryOp.Sub, left, right));
                        }
                        break;
                    }

                    case YaplOp.MUL:
                        PushBinary(stack, BinaryOp.Mul);
                        break;
                    case YaplOp.DIV:
                        PushBinary(stack, BinaryOp.Div);
                        break;
                    case YaplOp.MOD:
                        PushBinary(stack, BinaryOp.Mod);
                        break;
                    case YaplOp.LAND:
                        PushBinary(stack, BinaryOp.LogicalAnd);
                        break;
                    case YaplOp.LOR:
                        PushBinary(stack, BinaryOp.LogicalOr);
                        break;
                    case YaplOp.CEQ:
                        PushBinary(stack, BinaryOp.Eq);
                        break;
                    case YaplOp.CNE:
                        PushBinary(stack, BinaryOp.Ne);
                        break;
                    case YaplOp.CGT:
                        PushBinary(stack, BinaryOp.Gt);
                        break;
                    case YaplOp.CGE:
                        PushBinary(stack, BinaryOp.Ge);
                        break;
                    case YaplOp.CLT:
                        PushBinary(stack, BinaryOp.Lt);
                        break;
                    case YaplOp.CLE:
                        PushBinary(stack, BinaryOp.Le);
                        break;

                    case YaplOp.LNOT:
                    {
                        var operand = PopOrPlaceholder(stack);
                        stack.Add(NegateCondition(operand));
                        break;
                    }

                    case YaplOp.BAND:
                    case YaplOp.BOR:
                    case YaplOp.BNOT:
                        // No-ops in httpd's VM.
                        break;

                    case YaplOp.RET:
                    {
                        Expr? retVal = stack.Count > 0 && stack[^1] is not FrameMarkerExpr
                            ? PopOrPlaceholder(stack)
                            : null;
                        FlushDanglingStack(root, stack);
                        root.Statements.Add(new ReturnStmt(retVal));
                        root.Terminator = new ReturnTerminator();
                        root.Successors.Clear();
                        return;
                    }

                    case YaplOp.HALT:
                    {
                        FlushDanglingStack(root, stack);
                        root.Statements.Add(new HaltStmt());
                        root.Terminator = new HaltTerminator();
                        root.Successors.Clear();
                        return;
                    }

                    case YaplOp.J:
                    {
                        FlushDanglingStack(root, stack);
                        CopyTerminator(root, current);
                        return;
                    }

                    case YaplOp.BZ:
                    case YaplOp.BNE:
                    {
                        Expr cond;
                        if (insn.Op == YaplOp.BZ)
                        {
                            cond = PopOrPlaceholder(stack);
                        }
                        else
                        {
                            var right = PopOrPlaceholder(stack);
                            var left = PopOrPlaceholder(stack);
                            cond = new BinaryExpr(BinaryOp.Eq, left, right);
                        }

                        var origBranch = (BranchTerminator)current.Terminator;
                        if (TryCollapseTernary(cond, origBranch.TrueBlock, origBranch.FalseBlock, out var ternary, out int mergeIdx))
                        {
                            stack.Add(ternary);
                            var mergeBlock = _cfg.Blocks[mergeIdx];
                            mergeBlock.IsAbsorbed = true;
                            current = mergeBlock;
                            goto ContinueChain;
                        }

                        FlushDanglingStack(root, stack);
                        root.Terminator = new BranchTerminator(cond, origBranch.TrueBlock, origBranch.FalseBlock);
                        CopySuccessors(root, current);
                        return;
                    }
                }
            }

            // Reached end of current block without explicit jump/ret/halt -> fallthrough
            FlushDanglingStack(root, stack);
            CopyTerminator(root, current);
            return;

        ContinueChain:
            continue;
        }
    }

    private bool TryCollapseTernary(
        Expr condition,
        int trueBlockIdx,
        int falseBlockIdx,
        out TernaryExpr ternary,
        out int mergeBlockIdx)
    {
        ternary = null!;
        mergeBlockIdx = -1;

        if (trueBlockIdx < 0 || falseBlockIdx < 0 || trueBlockIdx == falseBlockIdx)
        {
            return false;
        }

        var trueBlock = _cfg.Blocks[trueBlockIdx];
        var falseBlock = _cfg.Blocks[falseBlockIdx];

        if (trueBlock.IsAbsorbed || falseBlock.IsAbsorbed)
        {
            return false;
        }

        if (trueBlock.Predecessors.Count != 1 || falseBlock.Predecessors.Count != 1)
        {
            return false;
        }

        var absorbed = new List<int>();
        if (!TryEvalPureBlockExpr(trueBlock, out var thenExpr, out int thenNext, absorbed))
        {
            return false;
        }

        if (!TryEvalPureBlockExpr(falseBlock, out var elseExpr, out int elseNext, absorbed))
        {
            return false;
        }

        if (thenNext < 0 || thenNext != elseNext || thenNext <= Math.Max(trueBlockIdx, falseBlockIdx))
        {
            return false;
        }

        var mergeBlock = _cfg.Blocks[thenNext];
        if (mergeBlock.IsAbsorbed || mergeBlock.Predecessors.Count != 2)
        {
            return false;
        }

        foreach (int idx in absorbed)
        {
            _cfg.Blocks[idx].IsAbsorbed = true;
        }

        ternary = new TernaryExpr(condition, thenExpr, elseExpr);
        mergeBlockIdx = thenNext;
        return true;
    }

    private bool TryEvalPureBlockExpr(
        BasicBlock block,
        out Expr result,
        out int exitBlockIdx,
        List<int> absorbed)
    {
        result = null!;
        exitBlockIdx = -1;

        var stack = new List<Expr>();
        var current = block;
        var localAbsorbed = new List<int> { block.Index };

        while (true)
        {
            var insns = current.Instructions;
            for (int i = 0; i < insns.Count; i++)
            {
                var insn = insns[i];
                switch (insn.Op)
                {
                    case YaplOp.LDCI:
                        stack.Add(new IntLiteralExpr(insn.Operand));
                        break;
                    case YaplOp.LDCS:
                        stack.Add(new StringLiteralExpr(_file.StringPool[(int)insn.Operand]));
                        break;
                    case YaplOp.LDL:
                    case YaplOp.ADL:
                        stack.Add(new LocalVarExpr((int)insn.Operand));
                        break;
                    case YaplOp.LDG:
                    case YaplOp.ADG:
                        stack.Add(new GlobalVarExpr(_file.StringPool[(int)insn.Operand]));
                        break;
                    case YaplOp.LDA:
                    case YaplOp.ADA:
                        stack.Add(new ArgVarExpr((int)insn.Operand));
                        break;
                    case YaplOp.LDN:
                        stack.Add(new DynamicVarExpr((int)insn.Operand));
                        break;
                    case YaplOp.AAE:
                    case YaplOp.AME:
                    {
                        if (stack.Count < 2) return false;
                        var target = PopOrPlaceholder(stack);
                        var idx = PopOrPlaceholder(stack);
                        stack.Add(new IndexExpr(target, idx, insn.Op == YaplOp.AME, false));
                        break;
                    }
                    case YaplOp.LDI:
                        if (stack.Count < 1) return false;
                        break;
                    case YaplOp.LDK:
                        if (stack.Count < 1) return false;
                        stack.Add(new KeyOfExpr(PopOrPlaceholder(stack)));
                        break;
                    case YaplOp.MBP:
                        stack.Add(FrameMarker);
                        break;
                    case YaplOp.CALL:
                    case YaplOp.STR_GET:
                    case YaplOp.TPL_READ:
                    {
                        if (!HasFrameMarker(stack)) return false;
                        string name = insn.Op switch
                        {
                            YaplOp.CALL => _file.StringPool[(int)insn.Operand],
                            YaplOp.STR_GET => "str:get",
                            YaplOp.TPL_READ => "tpl:read",
                            _ => throw new InvalidOperationException(),
                        };
                        stack.Add(new CallExpr(name, PopCallArgs(stack)));
                        break;
                    }
                    case YaplOp.ADD:
                    case YaplOp.SUB:
                    case YaplOp.MUL:
                    case YaplOp.DIV:
                    case YaplOp.MOD:
                    case YaplOp.LAND:
                    case YaplOp.LOR:
                    case YaplOp.CEQ:
                    case YaplOp.CNE:
                    case YaplOp.CGT:
                    case YaplOp.CGE:
                    case YaplOp.CLT:
                    case YaplOp.CLE:
                    {
                        if (stack.Count < 2) return false;
                        var r = PopOrPlaceholder(stack);
                        var l = PopOrPlaceholder(stack);
                        if (insn.Op == YaplOp.SUB && l is IntLiteralExpr { Value: 0 })
                        {
                            stack.Add(r is IntLiteralExpr il ? new IntLiteralExpr(-il.Value) : new UnaryExpr(UnaryOp.Negate, r));
                        }
                        else
                        {
                            stack.Add(new BinaryExpr(MapBinaryOp(insn.Op), l, r));
                        }
                        break;
                    }
                    case YaplOp.LNOT:
                        if (stack.Count < 1) return false;
                        stack.Add(NegateCondition(PopOrPlaceholder(stack)));
                        break;

                    case YaplOp.J:
                    {
                        if (stack.Count != 1 || stack[0] is FrameMarkerExpr) return false;
                        if (current.Terminator is not JumpTerminator jt) return false;
                        result = stack[0];
                        exitBlockIdx = jt.TargetBlock;
                        absorbed.AddRange(localAbsorbed);
                        return true;
                    }

                    case YaplOp.BZ:
                    case YaplOp.BNE:
                    {
                        Expr cond;
                        if (insn.Op == YaplOp.BZ)
                        {
                            if (stack.Count < 1) return false;
                            cond = PopOrPlaceholder(stack);
                        }
                        else
                        {
                            if (stack.Count < 2) return false;
                            var r = PopOrPlaceholder(stack);
                            var l = PopOrPlaceholder(stack);
                            cond = new BinaryExpr(BinaryOp.Eq, l, r);
                        }

                        if (current.Terminator is not BranchTerminator br) return false;
                        var nestedAbsorbed = new List<int>();
                        if (br.TrueBlock < 0 || br.FalseBlock < 0 || br.TrueBlock == br.FalseBlock) return false;
                        var tb = _cfg.Blocks[br.TrueBlock];
                        var fb = _cfg.Blocks[br.FalseBlock];
                        if (tb.Predecessors.Count != 1 || fb.Predecessors.Count != 1) return false;
                        if (!TryEvalPureBlockExpr(tb, out var tExpr, out int tNext, nestedAbsorbed)) return false;
                        if (!TryEvalPureBlockExpr(fb, out var fExpr, out int fNext, nestedAbsorbed)) return false;
                        if (tNext < 0 || tNext != fNext || _cfg.Blocks[tNext].Predecessors.Count != 2) return false;

                        localAbsorbed.AddRange(nestedAbsorbed);
                        localAbsorbed.Add(tNext);
                        stack.Add(new TernaryExpr(cond, tExpr, fExpr));
                        current = _cfg.Blocks[tNext];
                        goto NextPureBlock;
                    }

                    default:
                        // Side-effecting or unsupported opcode in pure expression block.
                        return false;
                }
            }

            if (stack.Count == 1 && stack[0] is not FrameMarkerExpr &&
                current.Terminator is FallThroughTerminator ft && ft.NextBlock >= 0)
            {
                result = stack[0];
                exitBlockIdx = ft.NextBlock;
                absorbed.AddRange(localAbsorbed);
                return true;
            }

            return false;

        NextPureBlock:
            continue;
        }
    }

    private static void PushCallResult(
        BasicBlock root,
        List<Expr> stack,
        Expr call,
        bool isStatementOutputCall,
        YaplOp? nextOp)
    {
        // Template compiler frequently omits POP after str:print / tpl:source.
        // If we are not inside an outer MBP argument list and the next instruction does not consume
        // the return value, emit the output call directly as a statement instead of leaking "" on stack.
        if (isStatementOutputCall && !HasFrameMarker(stack) && !IsStackConsumer(nextOp))
        {
            root.Statements.Add(new ExprStmt(call));
            return;
        }

        stack.Add(call);
    }

    private static bool IsStackConsumer(YaplOp? op) => op is
        YaplOp.POP or YaplOp.STO or YaplOp.STK or YaplOp.LDI or YaplOp.LDK or
        YaplOp.AAE or YaplOp.AAEW or YaplOp.AME or YaplOp.AMEW or
        YaplOp.ADD or YaplOp.SUB or YaplOp.MUL or YaplOp.DIV or YaplOp.MOD or
        YaplOp.LAND or YaplOp.LOR or YaplOp.LNOT or
        YaplOp.CEQ or YaplOp.CNE or YaplOp.CGT or YaplOp.CGE or YaplOp.CLT or YaplOp.CLE or
        YaplOp.BZ or YaplOp.BNE or YaplOp.RET or YaplOp.CALLD;

    private static bool HasFrameMarker(List<Expr> stack)
    {
        for (int i = stack.Count - 1; i >= 0; i--)
        {
            if (stack[i] is FrameMarkerExpr)
            {
                return true;
            }
        }
        return false;
    }

    private static List<Expr> PopCallArgs(List<Expr> stack)
    {
        int markerIdx = -1;
        for (int i = stack.Count - 1; i >= 0; i--)
        {
            if (stack[i] is FrameMarkerExpr)
            {
                markerIdx = i;
                break;
            }
        }

        if (markerIdx < 0)
        {
            return [];
        }

        int argCount = stack.Count - markerIdx - 1;
        var args = new List<Expr>(argCount);
        for (int i = markerIdx + 1; i < stack.Count; i++)
        {
            args.Add(stack[i]);
        }

        stack.RemoveRange(markerIdx, stack.Count - markerIdx);
        return args;
    }

    private static Expr PopOrPlaceholder(List<Expr> stack)
    {
        for (int i = stack.Count - 1; i >= 0; i--)
        {
            if (stack[i] is not FrameMarkerExpr)
            {
                var val = stack[i];
                stack.RemoveAt(i);
                return val;
            }
        }

        return new StringLiteralExpr("");
    }

    private static void PushBinary(List<Expr> stack, BinaryOp op)
    {
        var right = PopOrPlaceholder(stack);
        var left = PopOrPlaceholder(stack);
        stack.Add(new BinaryExpr(op, left, right));
    }

    private static BinaryOp MapBinaryOp(YaplOp op) => op switch
    {
        YaplOp.ADD => BinaryOp.Add,
        YaplOp.SUB => BinaryOp.Sub,
        YaplOp.MUL => BinaryOp.Mul,
        YaplOp.DIV => BinaryOp.Div,
        YaplOp.MOD => BinaryOp.Mod,
        YaplOp.LAND => BinaryOp.LogicalAnd,
        YaplOp.LOR => BinaryOp.LogicalOr,
        YaplOp.CEQ => BinaryOp.Eq,
        YaplOp.CNE => BinaryOp.Ne,
        YaplOp.CGT => BinaryOp.Gt,
        YaplOp.CGE => BinaryOp.Ge,
        YaplOp.CLT => BinaryOp.Lt,
        YaplOp.CLE => BinaryOp.Le,
        _ => throw new ArgumentOutOfRangeException(nameof(op), op, null),
    };

    private static void FlushDanglingStack(BasicBlock root, List<Expr> stack)
    {
        foreach (var expr in stack)
        {
            if (expr is not FrameMarkerExpr && IsMeaningfulExprStmt(expr))
            {
                root.Statements.Add(new ExprStmt(expr));
            }
        }
        stack.Clear();
    }

    private static bool IsMeaningfulExprStmt(Expr expr) => expr is not (IntLiteralExpr or StringLiteralExpr);

    private void CopyTerminator(BasicBlock root, BasicBlock tail)
    {
        if (ReferenceEquals(root, tail))
        {
            return;
        }

        root.EndPc = tail.EndPc;
        root.Terminator = tail.Terminator;
        CopySuccessors(root, tail);
    }

    private void CopySuccessors(BasicBlock root, BasicBlock tail)
    {
        if (ReferenceEquals(root, tail))
        {
            return;
        }

        root.EndPc = tail.EndPc;
        root.Successors.Clear();
        foreach (int succ in tail.Successors)
        {
            root.Successors.Add(succ);
            _cfg.RetargetPredecessor(succ, tail.Index, root.Index);
        }
    }

    public static Expr NegateCondition(Expr expr) => expr switch
    {
        UnaryExpr { Op: UnaryOp.LogicalNot, Operand: var inner } => inner,
        BinaryExpr { Op: BinaryOp.Eq, Left: var l, Right: var r } => new BinaryExpr(BinaryOp.Ne, l, r),
        BinaryExpr { Op: BinaryOp.Ne, Left: var l, Right: var r } => new BinaryExpr(BinaryOp.Eq, l, r),
        _ => new UnaryExpr(UnaryOp.LogicalNot, expr),
    };
}
