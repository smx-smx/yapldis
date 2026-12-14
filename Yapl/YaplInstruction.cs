namespace YaplDis.Yapl;

public readonly record struct YaplInstruction(int Pc, int Size, YaplOp Op, uint Operand)
{
    public int NextPc => Pc + Size;
}
