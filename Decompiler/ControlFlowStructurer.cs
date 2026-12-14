using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public sealed class ControlFlowStructurer
{
    private sealed record LoopContext(int HeaderBlock, int ContinueBlock, int BreakBlock);

    private readonly YaplCfg _cfg;
    private readonly Dictionary<int, int> _loopMaxLatch = new();
    private readonly HashSet<int> _neededLabels = [];
    private readonly HashSet<int> _coveredBlocks = [];
    private int _unstructuredJumpCount;

    public ControlFlowStructurer(YaplCfg cfg)
    {
        _cfg = cfg;
        FindLoops();
    }

    public DecompiledFunction Structure(string name, bool isTpl)
    {
        if (_cfg.Blocks.Count == 0)
        {
            return new DecompiledFunction(name, 0, Array.Empty<Stmt>(), 0);
        }

        int prologueParamCount = isTpl ? 0 : ExtractPrologueParams();
        int maxArgIndex = FindMaxArgIndex();
        int paramCount = Math.Max(prologueParamCount, maxArgIndex + 1);

        var stmts = StructureRegion(0, _cfg.Blocks.Count, _cfg.Blocks.Count, loop: null);

        if (prologueParamCount > 0)
        {
            stmts = RewritePrologueLocals(stmts, prologueParamCount);
        }

        stmts = UpgradeWhileToFor(stmts);
        stmts = StripTrailingHalt(stmts);

        int uncovered = CountUncoveredReachableBlocks();
        return new DecompiledFunction(name, paramCount, stmts, _unstructuredJumpCount, uncovered);
    }

    private void FindLoops()
    {
        for (int b = 0; b < _cfg.Blocks.Count; b++)
        {
            var block = _cfg.Blocks[b];
            if (block.IsAbsorbed)
            {
                continue;
            }

            if (block.Terminator is JumpTerminator jt && jt.TargetBlock <= b)
            {
                int header = jt.TargetBlock;
                if (!_loopMaxLatch.TryGetValue(header, out int prev) || b > prev)
                {
                    _loopMaxLatch[header] = b;
                }
            }
        }
    }

    private List<Stmt> StructureRegion(int start, int limit, int merge, LoopContext? loop)
    {
        var result = new List<Stmt>();
        int cur = start;
        var visited = new HashSet<int>();

        while (cur >= 0 && cur < limit)
        {
            var block = _cfg.Blocks[cur];
            if (block.IsAbsorbed)
            {
                cur++;
                continue;
            }

            if (!visited.Add(cur))
            {
                EmitGoto(result, cur, merge, loop);
                break;
            }

            _coveredBlocks.Add(cur);

            // 1. Check if this block starts a natural loop (unless we are already structuring its body).
            if (_loopMaxLatch.TryGetValue(cur, out int maxLatch) &&
                (loop is null || loop.HeaderBlock != cur) &&
                maxLatch < limit)
            {
                int exitBlock = StructureLoop(result, cur, maxLatch, limit, merge);
                cur = exitBlock;
                continue;
            }

            // 2. Check if this block starts a switch dispatch table (after emitting block's own pre-switch stmts).
            if (TryMatchSwitch(cur, limit, merge, out var switchInfo))
            {
                int blockStmtStart = result.Count;
                result.AddRange(block.Statements);
                if (_neededLabels.Contains(cur))
                {
                    result.Insert(blockStmtStart, new LabelStmt(block.StartPc));
                }

                var swStmt = BuildSwitchStmt(switchInfo, loop);
                result.Add(swStmt);
                cur = switchInfo.EndBlock;
                continue;
            }

            int labelInsertPos = result.Count;
            result.AddRange(block.Statements);

            switch (block.Terminator)
            {
                case ReturnTerminator:
                case HaltTerminator:
                    MaybeInsertLabel(result, labelInsertPos, cur);
                    return result;

                case FallThroughTerminator ft:
                    MaybeInsertLabel(result, labelInsertPos, cur);
                    if (ft.NextBlock < 0 || ft.NextBlock == merge || ft.NextBlock >= limit)
                    {
                        return result;
                    }
                    cur = ft.NextBlock;
                    break;

                case JumpTerminator jt:
                    MaybeInsertLabel(result, labelInsertPos, cur);
                    if (jt.TargetBlock == merge)
                    {
                        return result;
                    }

                    if (loop is not null && jt.TargetBlock == loop.BreakBlock)
                    {
                        result.Add(new BreakStmt());
                        return result;
                    }

                    if (loop is not null && jt.TargetBlock == loop.ContinueBlock)
                    {
                        result.Add(new ContinueStmt());
                        return result;
                    }

                    if (jt.TargetBlock > cur && jt.TargetBlock < limit && !visited.Contains(jt.TargetBlock))
                    {
                        // Forward jump within the region — if unreachable code lies between, just follow if safe,
                        // otherwise emit goto so we don't drop reachable blocks.
                        if (AreIntermediateBlocksDead(cur + 1, jt.TargetBlock))
                        {
                            cur = jt.TargetBlock;
                            break;
                        }
                    }

                    EmitGoto(result, jt.TargetBlock, merge, loop);
                    return result;

                case BranchTerminator br:
                {
                    MaybeInsertLabel(result, labelInsertPos, cur);
                    int nextAfterIf = StructureBranch(result, cur, br, limit, merge, loop);
                    if (nextAfterIf < 0 || nextAfterIf == merge || nextAfterIf >= limit)
                    {
                        return result;
                    }
                    cur = nextAfterIf;
                    break;
                }
            }
        }

        return result;
    }

    private int StructureLoop(List<Stmt> output, int header, int maxLatch, int limit, int outerMerge)
    {
        var headerBlock = _cfg.Blocks[header];
        int afterLatch = NextActiveBlock(maxLatch + 1, _cfg.Blocks.Count);

        // Determine loop exit block (typically the false branch target of header, or first block after maxLatch).
        int exitBlock = afterLatch;
        bool isTopTestedWhile = false;
        Expr whileCond = new IntLiteralExpr(1);
        int bodyStart = header;

        if (headerBlock.Statements.Count == 0 &&
            headerBlock.Terminator is BranchTerminator hbr &&
            hbr.TrueBlock > header && hbr.TrueBlock <= maxLatch &&
            (hbr.FalseBlock < 0 || hbr.FalseBlock > maxLatch))
        {
            isTopTestedWhile = true;
            whileCond = hbr.Condition;
            bodyStart = hbr.TrueBlock;
            exitBlock = hbr.FalseBlock >= 0 ? hbr.FalseBlock : afterLatch;
        }
        else
        {
            // Find smallest forward branch target escaping [header..maxLatch].
            int bestExit = -1;
            for (int b = header; b <= maxLatch; b++)
            {
                var blk = _cfg.Blocks[b];
                if (blk.IsAbsorbed) continue;
                foreach (int succ in blk.Successors)
                {
                    if (succ > maxLatch && (bestExit < 0 || succ < bestExit))
                    {
                        bestExit = succ;
                    }
                }
            }
            if (bestExit >= 0)
            {
                exitBlock = bestExit;
            }
        }

        // Check if the latch block is a dedicated single-step block (e.g., INCL [i]; J #header)
        // targeted by internal jumps (continue statements).
        int continueTarget = header;
        var latchBlock = _cfg.Blocks[maxLatch];
        Stmt? liftedStep = null;
        int bodyLimit = maxLatch + 1;

        if (isTopTestedWhile &&
            maxLatch > bodyStart &&
            latchBlock.Statements.Count == 1 &&
            latchBlock.Statements[0] is IncrementStmt or AssignStmt &&
            latchBlock.Terminator is JumpTerminator { TargetBlock: var lt } && lt == header)
        {
            liftedStep = latchBlock.Statements[0];
            continueTarget = maxLatch;
            bodyLimit = maxLatch;
            _coveredBlocks.Add(maxLatch);
        }

        var innerLoop = new LoopContext(header, continueTarget, exitBlock);
        List<Stmt> body;
        if (isTopTestedWhile)
        {
            body = StructureRegion(bodyStart, bodyLimit, continueTarget, innerLoop);
            if (liftedStep is not null)
            {
                // Keep step at the end of while body (will be promoted to ForStmt if matching init precedes it,
                // unless explicit continue statements target it, in which case ForStmt handles continue semantics cleanly).
                if (ContainsContinue(body))
                {
                    output.Add(new ForStmt(null, whileCond, liftedStep, body));
                    return exitBlock == outerMerge || exitBlock >= limit ? limit : exitBlock;
                }
                body.Add(liftedStep);
            }
            output.Add(new WhileStmt(whileCond, body));
        }
        else
        {
            body = StructureRegion(header, maxLatch + 1, header, innerLoop);
            output.Add(new WhileStmt(new IntLiteralExpr(1), body));
        }

        return exitBlock == outerMerge || exitBlock >= limit ? limit : exitBlock;
    }

    private int StructureBranch(
        List<Stmt> output,
        int cur,
        BranchTerminator br,
        int limit,
        int merge,
        LoopContext? loop)
    {
        int trueBlock = br.TrueBlock;
        int falseBlock = br.FalseBlock;

        // Case 1: False target leaves the current region or breaks/continues enclosing loop.
        if (falseBlock < 0 || falseBlock == merge || falseBlock >= limit)
        {
            if (falseBlock == merge)
            {
                var thenBody = StructureRegion(trueBlock, limit, merge, loop);
                output.Add(new IfStmt(br.Condition, thenBody, Array.Empty<Stmt>()));
                return merge;
            }

            if (loop is not null && falseBlock == loop.BreakBlock)
            {
                output.Add(new IfStmt(StackLifter.NegateCondition(br.Condition), [new BreakStmt()], Array.Empty<Stmt>()));
                return trueBlock;
            }

            if (loop is not null && falseBlock == loop.ContinueBlock)
            {
                output.Add(new IfStmt(StackLifter.NegateCondition(br.Condition), [new ContinueStmt()], Array.Empty<Stmt>()));
                return trueBlock;
            }

            if (falseBlock >= 0)
            {
                _neededLabels.Add(falseBlock);
                _unstructuredJumpCount++;
                output.Add(new CondGotoStmt(StackLifter.NegateCondition(br.Condition), _cfg.Blocks[falseBlock].StartPc));
            }
            return trueBlock;
        }

        // Case 2: Standard forward if or if/else inside [cur .. limit).
        if (falseBlock > cur && falseBlock < limit)
        {
            int beforeFalse = PrevActiveBlock(falseBlock - 1, trueBlock);
            int joinBlock = -1;

            if (beforeFalse >= trueBlock &&
                _cfg.Blocks[beforeFalse].Terminator is JumpTerminator jt &&
                jt.TargetBlock > falseBlock &&
                jt.TargetBlock <= limit)
            {
                // Make sure jt.TargetBlock is actually an else-merge (not an enclosing loop break/continue).
                bool isLoopBreakOrContinue = loop is not null &&
                    (jt.TargetBlock == loop.BreakBlock || jt.TargetBlock == loop.ContinueBlock);

                if (!isLoopBreakOrContinue)
                {
                    joinBlock = jt.TargetBlock;
                }
            }

            if (joinBlock > falseBlock)
            {
                var thenBody = StructureRegion(trueBlock, falseBlock, joinBlock, loop);
                var elseBody = StructureRegion(falseBlock, joinBlock, joinBlock, loop);
                output.Add(new IfStmt(br.Condition, thenBody, elseBody));
                return joinBlock;
            }
            else
            {
                var thenBody = StructureRegion(trueBlock, falseBlock, falseBlock, loop);
                output.Add(new IfStmt(br.Condition, thenBody, Array.Empty<Stmt>()));
                return falseBlock;
            }
        }

        // Case 3: Unusual backward conditional branch (not seen in staging/www, safe fallback).
        _neededLabels.Add(falseBlock);
        _unstructuredJumpCount++;
        output.Add(new CondGotoStmt(StackLifter.NegateCondition(br.Condition), _cfg.Blocks[falseBlock].StartPc));
        return trueBlock;
    }

    private sealed record SwitchMatch(
        Expr Subject,
        List<int> DispatchBlocks,
        List<(Expr Value, int TargetBlock)> Cases,
        int DefaultBlock,
        int EndBlock);

    private bool TryMatchSwitch(int startBlock, int limit, int merge, out SwitchMatch match)
    {
        match = null!;
        var dispatchBlocks = new List<int>();
        var cases = new List<(Expr Value, int TargetBlock)>();
        Expr? subject = null;
        int cur = startBlock;

        while (cur >= 0 && cur < limit)
        {
            var blk = _cfg.Blocks[cur];
            if (blk.IsAbsorbed)
            {
                cur++;
                continue;
            }

            if (cur != startBlock && blk.Statements.Count > 0)
            {
                break;
            }

            if (blk.Terminator is not BranchTerminator br)
            {
                break;
            }

            // ADB's compiler emits: <subject>; <caseVal>; CNE; BZ #caseBody
            // In our BranchTerminator: Condition = BinaryExpr(Ne, subject, caseVal),
            // FalseBlock = caseBody (taken when CNE == 0, i.e., subject == caseVal),
            // TrueBlock = next test block!
            if (br.Condition is not BinaryExpr { Op: BinaryOp.Ne, Left: var lhs, Right: var rhs })
            {
                break;
            }

            if (br.FalseBlock <= cur || br.FalseBlock >= limit)
            {
                break;
            }

            if (subject is null)
            {
                subject = lhs;
            }
            else if (!subject.Equals(lhs))
            {
                break;
            }

            dispatchBlocks.Add(cur);
            cases.Add((rhs, br.FalseBlock));
            cur = br.TrueBlock;
        }

        if (cases.Count < 2 || subject is null || cur < 0 || cur >= limit)
        {
            return false;
        }

        // After the last dispatch check, ADB emits an empty block jumping to default or switch-end.
        var tail = _cfg.Blocks[cur];
        if (tail.Statements.Count != 0 || tail.Terminator is not JumpTerminator tailJump)
        {
            return false;
        }
        dispatchBlocks.Add(cur);

        int defaultOrEnd = tailJump.TargetBlock;
        if (defaultOrEnd <= cur || defaultOrEnd > limit)
        {
            return false;
        }

        // Verify all case targets lie strictly after tail and in non-decreasing order
        // (multiple case labels may share the same body block, e.g., case 0: case 1:).
        int prevTarget = cur;
        var distinctTargets = new List<int>();
        foreach (var (_, target) in cases)
        {
            if (target <= cur || target < prevTarget || target >= limit)
            {
                return false;
            }
            if (distinctTargets.Count == 0 || distinctTargets[^1] != target)
            {
                distinctTargets.Add(target);
            }
            prevTarget = target;
        }

        // Determine switchEnd: check where case bodies jump to.
        int switchEnd = defaultOrEnd;
        for (int i = 0; i < distinctTargets.Count; i++)
        {
            int cStart = distinctTargets[i];
            int cNext = i + 1 < distinctTargets.Count ? distinctTargets[i + 1] : defaultOrEnd;
            if (cNext <= cStart)
            {
                return false;
            }

            int lastInCase = PrevActiveBlock(cNext - 1, cStart);
            if (lastInCase >= cStart && _cfg.Blocks[lastInCase].Terminator is JumpTerminator cjt)
            {
                if (cjt.TargetBlock > switchEnd && cjt.TargetBlock <= limit)
                {
                    switchEnd = cjt.TargetBlock;
                }
            }
        }

        // If defaultOrEnd < switchEnd, then [defaultOrEnd .. switchEnd) is a default: branch!
        int defaultBlock = defaultOrEnd < switchEnd ? defaultOrEnd : -1;
        if (switchEnd > limit)
        {
            return false;
        }

        match = new SwitchMatch(subject, dispatchBlocks, cases, defaultBlock, switchEnd);
        return true;
    }

    private SwitchStmt BuildSwitchStmt(SwitchMatch info, LoopContext? outerLoop)
    {
        foreach (int db in info.DispatchBlocks)
        {
            _coveredBlocks.Add(db);
        }
        var switchLoop = new LoopContext(
            outerLoop?.HeaderBlock ?? -1,
            outerLoop?.ContinueBlock ?? -1,
            info.EndBlock);

        // Group consecutive case labels sharing the same target block.
        var grouped = new List<(List<Expr> Values, int TargetBlock)>();
        foreach (var (val, target) in info.Cases)
        {
            if (grouped.Count > 0 && grouped[^1].TargetBlock == target)
            {
                grouped[^1].Values.Add(val);
            }
            else
            {
                grouped.Add(([val], target));
            }
        }

        var builtCases = new List<SwitchCase>(grouped.Count);
        for (int i = 0; i < grouped.Count; i++)
        {
            var (vals, target) = grouped[i];
            int nextStart = i + 1 < grouped.Count
                ? grouped[i + 1].TargetBlock
                : (info.DefaultBlock >= 0 ? info.DefaultBlock : info.EndBlock);

            var body = StructureRegion(target, nextStart, info.EndBlock, switchLoop);
            builtCases.Add(new SwitchCase(vals, body));
        }

        IReadOnlyList<Stmt>? defaultBody = null;
        if (info.DefaultBlock >= 0)
        {
            defaultBody = StructureRegion(info.DefaultBlock, info.EndBlock, info.EndBlock, switchLoop);
        }

        return new SwitchStmt(info.Subject, builtCases, defaultBody);
    }

    private int ExtractPrologueParams()
    {
        var stmts = _cfg.Blocks[0].Statements;
        int count = 0;
        while (count < stmts.Count &&
               stmts[count] is AssignStmt
               {
                   Target: LocalVarExpr { Index: var li },
                   Value: ArgVarExpr { Index: var ai },
               } &&
               li == count && ai == count)
        {
            count++;
        }

        if (count > 0)
        {
            stmts.RemoveRange(0, count);
        }

        return count;
    }

    private int FindMaxArgIndex()
    {
        int max = -1;
        foreach (var block in _cfg.Blocks)
        {
            if (block.IsAbsorbed) continue;
            foreach (var insn in block.Instructions)
            {
                if (insn.Op is YaplOp.LDA or YaplOp.ADA)
                {
                    int idx = (int)insn.Operand;
                    if (idx > max) max = idx;
                }
            }
        }
        return max;
    }

    private static List<Stmt> RewritePrologueLocals(IReadOnlyList<Stmt> stmts, int paramCount)
    {
        var list = new List<Stmt>(stmts.Count);
        foreach (var s in stmts)
        {
            list.Add(RewriteStmtLocals(s, paramCount));
        }
        return list;
    }

    private static Stmt RewriteStmtLocals(Stmt stmt, int paramCount) => stmt switch
    {
        AssignStmt a => new AssignStmt(RewriteExprLocals(a.Target, paramCount), RewriteExprLocals(a.Value, paramCount)),
        ExprStmt e => new ExprStmt(RewriteExprLocals(e.Expression, paramCount)),
        ReturnStmt r => new ReturnStmt(r.Value is null ? null : RewriteExprLocals(r.Value, paramCount)),
        IfStmt i => new IfStmt(
            RewriteExprLocals(i.Condition, paramCount),
            RewritePrologueLocals(i.ThenBody, paramCount),
            RewritePrologueLocals(i.ElseBody, paramCount)),
        WhileStmt w => new WhileStmt(
            RewriteExprLocals(w.Condition, paramCount),
            RewritePrologueLocals(w.Body, paramCount)),
        ForStmt f => new ForStmt(
            f.Init is null ? null : RewriteStmtLocals(f.Init, paramCount),
            RewriteExprLocals(f.Condition, paramCount),
            f.Step is null ? null : RewriteStmtLocals(f.Step, paramCount),
            RewritePrologueLocals(f.Body, paramCount)),
        SwitchStmt sw => new SwitchStmt(
            RewriteExprLocals(sw.Subject, paramCount),
            sw.Cases.Select(c => new SwitchCase(
                c.Values.Select(v => RewriteExprLocals(v, paramCount)).ToList(),
                RewritePrologueLocals(c.Body, paramCount))).ToList(),
            sw.DefaultBody is null ? null : RewritePrologueLocals(sw.DefaultBody, paramCount)),
        CondGotoStmt cg => new CondGotoStmt(RewriteExprLocals(cg.Condition, paramCount), cg.TargetPc),
        _ => stmt,
    };

    private static Expr RewriteExprLocals(Expr expr, int paramCount) => expr switch
    {
        LocalVarExpr lv when lv.Index < paramCount => new ArgVarExpr(lv.Index),
        IndexExpr ix => new IndexExpr(
            RewriteExprLocals(ix.Target, paramCount),
            RewriteExprLocals(ix.Index, paramCount),
            ix.IsMap,
            ix.CreateOnWrite),
        KeyOfExpr k => new KeyOfExpr(RewriteExprLocals(k.Target, paramCount)),
        UnaryExpr u => new UnaryExpr(u.Op, RewriteExprLocals(u.Operand, paramCount)),
        BinaryExpr b => new BinaryExpr(b.Op, RewriteExprLocals(b.Left, paramCount), RewriteExprLocals(b.Right, paramCount)),
        CallExpr c => new CallExpr(c.Target, c.Arguments.Select(a => RewriteExprLocals(a, paramCount)).ToList()),
        DynamicCallExpr dc => new DynamicCallExpr(
            RewriteExprLocals(dc.Target, paramCount),
            dc.Arguments.Select(a => RewriteExprLocals(a, paramCount)).ToList()),
        AssignExpr ae => new AssignExpr(RewriteExprLocals(ae.Target, paramCount), RewriteExprLocals(ae.Value, paramCount)),
        TernaryExpr te => new TernaryExpr(
            RewriteExprLocals(te.Condition, paramCount),
            RewriteExprLocals(te.ThenExpr, paramCount),
            RewriteExprLocals(te.ElseExpr, paramCount)),
        _ => expr,
    };

    private static List<Stmt> UpgradeWhileToFor(IReadOnlyList<Stmt> stmts)
    {
        var result = new List<Stmt>(stmts.Count);
        for (int i = 0; i < stmts.Count; i++)
        {
            var cur = UpgradeNestedLoops(stmts[i]);

            // Pattern 1: v = init; while (cond) { ...; v++; } -> for (v = init; cond; v++) { ... }
            if (cur is AssignStmt { Target: LocalVarExpr { Index: var initIdx } } initAssign &&
                i + 1 < stmts.Count)
            {
                var next = UpgradeNestedLoops(stmts[i + 1]);
                if (next is WhileStmt w &&
                    w.Body.Count >= 1 &&
                    w.Body[^1] is IncrementStmt { LocalIndex: var stepIdx } inc &&
                    stepIdx == initIdx)
                {
                    var trimmedBody = w.Body.Take(w.Body.Count - 1).ToList();
                    result.Add(new ForStmt(initAssign, w.Condition, inc, trimmedBody));
                    i++;
                    continue;
                }

                if (next is ForStmt f &&
                    f.Init is null &&
                    f.Step is IncrementStmt { LocalIndex: var fStepIdx } &&
                    fStepIdx == initIdx)
                {
                    result.Add(f with { Init = initAssign });
                    i++;
                    continue;
                }
            }

            result.Add(cur);
        }

        return result;
    }

    private static Stmt UpgradeNestedLoops(Stmt stmt) => stmt switch
    {
        IfStmt i => new IfStmt(i.Condition, UpgradeWhileToFor(i.ThenBody), UpgradeWhileToFor(i.ElseBody)),
        WhileStmt w => new WhileStmt(w.Condition, UpgradeWhileToFor(w.Body)),
        ForStmt f => f with { Body = UpgradeWhileToFor(f.Body) },
        SwitchStmt sw => new SwitchStmt(
            sw.Subject,
            sw.Cases.Select(c => new SwitchCase(c.Values, UpgradeWhileToFor(c.Body))).ToList(),
            sw.DefaultBody is null ? null : UpgradeWhileToFor(sw.DefaultBody)),
        _ => stmt,
    };

    private static List<Stmt> StripTrailingHalt(List<Stmt> stmts)
    {
        if (stmts.Count > 0 && stmts[^1] is HaltStmt)
        {
            stmts.RemoveAt(stmts.Count - 1);
        }
        return stmts;
    }

    private static bool ContainsContinue(IReadOnlyList<Stmt> stmts)
    {
        foreach (var s in stmts)
        {
            switch (s)
            {
                case ContinueStmt:
                    return true;
                case IfStmt i when ContainsContinue(i.ThenBody) || ContainsContinue(i.ElseBody):
                    return true;
                case SwitchStmt sw when sw.Cases.Any(c => ContainsContinue(c.Body)) ||
                                        (sw.DefaultBody is not null && ContainsContinue(sw.DefaultBody)):
                    return true;
            }
        }
        return false;
    }

    private void EmitGoto(List<Stmt> output, int targetBlock, int merge, LoopContext? loop)
    {
        if (targetBlock == merge)
        {
            return;
        }

        if (loop is not null && targetBlock == loop.BreakBlock)
        {
            output.Add(new BreakStmt());
            return;
        }

        if (loop is not null && targetBlock == loop.ContinueBlock)
        {
            output.Add(new ContinueStmt());
            return;
        }

        _neededLabels.Add(targetBlock);
        _unstructuredJumpCount++;
        output.Add(new GotoStmt(_cfg.Blocks[targetBlock].StartPc));
    }

    private void MaybeInsertLabel(List<Stmt> output, int insertPos, int blockIndex)
    {
        if (_neededLabels.Contains(blockIndex))
        {
            output.Insert(insertPos, new LabelStmt(_cfg.Blocks[blockIndex].StartPc));
        }
    }

    private int NextActiveBlock(int start, int limit)
    {
        for (int b = start; b < limit; b++)
        {
            if (!_cfg.Blocks[b].IsAbsorbed)
            {
                return b;
            }
        }
        return limit;
    }

    private int PrevActiveBlock(int start, int minBlock)
    {
        for (int b = start; b >= minBlock; b--)
        {
            if (!_cfg.Blocks[b].IsAbsorbed)
            {
                return b;
            }
        }
        return -1;
    }

    private int CountUncoveredReachableBlocks()
    {
        var reachable = new HashSet<int>();
        var stack = new Stack<int>();
        if (_cfg.Blocks.Count > 0 && !_cfg.Blocks[0].IsAbsorbed)
        {
            reachable.Add(0);
            stack.Push(0);
        }

        while (stack.Count > 0)
        {
            int b = stack.Pop();
            foreach (int succ in _cfg.Blocks[b].Successors)
            {
                if (succ >= 0 && succ < _cfg.Blocks.Count && !_cfg.Blocks[succ].IsAbsorbed && reachable.Add(succ))
                {
                    stack.Push(succ);
                }
            }
        }

        int uncovered = 0;
        foreach (int b in reachable)
        {
            if (!_coveredBlocks.Contains(b))
            {
                uncovered++;
            }
        }
        return uncovered;
    }

    private bool AreIntermediateBlocksDead(int from, int to)
    {
        for (int b = from; b < to; b++)
        {
            var blk = _cfg.Blocks[b];
            if (!blk.IsAbsorbed && blk.Predecessors.Count > 0)
            {
                return false;
            }
        }
        return true;
    }
}
