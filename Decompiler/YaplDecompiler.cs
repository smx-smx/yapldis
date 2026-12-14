using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public static class YaplDecompiler
{
    public static DecompiledFile Decompile(YaplFile file)
    {
        var functions = new List<DecompiledFunction>();

        if (file.FileType == YaplFileType.Tpl)
        {
            string name = file.FilePath is not null
                ? Path.GetFileName(file.FilePath)
                : "<tpl>";
            functions.Add(DecompileInstructions(file, name, file.DecodeTpl(), isTpl: true));
        }
        else
        {
            foreach (var fn in file.Functions)
            {
                functions.Add(DecompileInstructions(file, fn.Name, file.DecodeFunction(fn), isTpl: false));
            }
        }

        return new DecompiledFile(file, functions);
    }

    public static DecompiledFunction DecompileFunction(YaplFile file, string functionName)
    {
        var insns = file.DecodeFunction(functionName);
        return DecompileInstructions(file, functionName, insns, isTpl: false);
    }

    private static DecompiledFunction DecompileInstructions(
        YaplFile file,
        string name,
        IReadOnlyList<YaplInstruction> instructions,
        bool isTpl)
    {
        var cfg = YaplCfg.Build(instructions);
        var lifter = new StackLifter(file, cfg);
        lifter.LiftAll();
        var structurer = new ControlFlowStructurer(cfg);
        return structurer.Structure(name, isTpl);
    }
}
