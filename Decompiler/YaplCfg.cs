using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public abstract record BlockTerminator;

public sealed record FallThroughTerminator(int NextBlock) : BlockTerminator;
public sealed record JumpTerminator(int TargetBlock) : BlockTerminator;
public sealed record BranchTerminator(Expr Condition, int TrueBlock, int FalseBlock) : BlockTerminator;
public sealed record ReturnTerminator() : BlockTerminator;
public sealed record HaltTerminator() : BlockTerminator;

public sealed class BasicBlock
{
    public int Index { get; }
    public int StartPc { get; }
    public int EndPc { get; internal set; }
    public IReadOnlyList<YaplInstruction> Instructions { get; }
    public List<int> Predecessors { get; } = [];
    public List<int> Successors { get; } = [];
    public List<Stmt> Statements { get; } = [];
    public BlockTerminator Terminator { get; internal set; } = new FallThroughTerminator(-1);
    public bool IsAbsorbed { get; internal set; }

    public BasicBlock(int index, IReadOnlyList<YaplInstruction> instructions)
    {
        Index = index;
        Instructions = instructions;
        StartPc = instructions[0].Pc;
        EndPc = instructions[^1].NextPc;
    }
}

public sealed class YaplCfg
{
    public IReadOnlyList<BasicBlock> Blocks { get; }
    public IReadOnlyDictionary<int, int> PcToBlock { get; }

    private YaplCfg(List<BasicBlock> blocks, Dictionary<int, int> pcToBlock)
    {
        Blocks = blocks;
        PcToBlock = pcToBlock;
    }

    public static YaplCfg Build(IReadOnlyList<YaplInstruction> instructions)
    {
        if (instructions.Count == 0)
        {
            return new YaplCfg([], new Dictionary<int, int>());
        }

        var pcToInsnIndex = new Dictionary<int, int>(instructions.Count);
        for (int i = 0; i < instructions.Count; i++)
        {
            pcToInsnIndex[instructions[i].Pc] = i;
        }

        var leaderIndices = new SortedSet<int> { 0 };
        for (int i = 0; i < instructions.Count; i++)
        {
            var insn = instructions[i];
            if (YaplOpInfo.IsBranch(insn.Op))
            {
                if (pcToInsnIndex.TryGetValue((int)insn.Operand, out int targetIdx))
                {
                    leaderIndices.Add(targetIdx);
                }

                if (i + 1 < instructions.Count)
                {
                    leaderIndices.Add(i + 1);
                }
            }
            else if (insn.Op is YaplOp.RET or YaplOp.HALT)
            {
                if (i + 1 < instructions.Count)
                {
                    leaderIndices.Add(i + 1);
                }
            }
        }

        var leaders = leaderIndices.ToList();
        var blocks = new List<BasicBlock>(leaders.Count);
        var pcToBlock = new Dictionary<int, int>(leaders.Count);

        for (int b = 0; b < leaders.Count; b++)
        {
            int startIdx = leaders[b];
            int endIdx = b + 1 < leaders.Count ? leaders[b + 1] : instructions.Count;
            var slice = new YaplInstruction[endIdx - startIdx];
            for (int k = 0; k < slice.Length; k++)
            {
                slice[k] = instructions[startIdx + k];
            }

            var block = new BasicBlock(b, slice);
            blocks.Add(block);
            pcToBlock[block.StartPc] = b;
        }

        for (int b = 0; b < blocks.Count; b++)
        {
            var block = blocks[b];
            var last = block.Instructions[^1];
            int fallThrough = b + 1 < blocks.Count ? b + 1 : -1;

            switch (last.Op)
            {
                case YaplOp.J:
                    if (pcToBlock.TryGetValue((int)last.Operand, out int jTarget))
                    {
                        AddEdge(blocks, b, jTarget);
                        block.Terminator = new JumpTerminator(jTarget);
                    }
                    else
                    {
                        block.Terminator = new HaltTerminator();
                    }
                    break;

                case YaplOp.BZ:
                case YaplOp.BNE:
                    if (fallThrough >= 0)
                    {
                        AddEdge(blocks, b, fallThrough);
                    }

                    if (pcToBlock.TryGetValue((int)last.Operand, out int brTarget))
                    {
                        AddEdge(blocks, b, brTarget);
                    }
                    else
                    {
                        brTarget = -1;
                    }

                    // Condition expression will be filled by StackLifter.
                    block.Terminator = new BranchTerminator(new IntLiteralExpr(1), fallThrough, brTarget);
                    break;

                case YaplOp.RET:
                    block.Terminator = new ReturnTerminator();
                    break;

                case YaplOp.HALT:
                    block.Terminator = new HaltTerminator();
                    break;

                default:
                    if (fallThrough >= 0)
                    {
                        AddEdge(blocks, b, fallThrough);
                    }
                    block.Terminator = new FallThroughTerminator(fallThrough);
                    break;
            }
        }

        return new YaplCfg(blocks, pcToBlock);
    }

    internal static void AddEdge(List<BasicBlock> blocks, int from, int to)
    {
        if (!blocks[from].Successors.Contains(to))
        {
            blocks[from].Successors.Add(to);
        }

        if (!blocks[to].Predecessors.Contains(from))
        {
            blocks[to].Predecessors.Add(from);
        }
    }

    internal void RetargetPredecessor(int targetBlockIdx, int oldPred, int newPred)
    {
        if (targetBlockIdx < 0)
        {
            return;
        }

        var preds = Blocks[targetBlockIdx].Predecessors;
        preds.Remove(oldPred);
        if (!preds.Contains(newPred))
        {
            preds.Add(newPred);
        }
    }
}
