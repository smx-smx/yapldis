using System.Diagnostics;
using System.Text;
using YaplDis.Decompiler;
using YaplDis.Yapl;

namespace YaplDis;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            PrintUsage();
            return args.Length == 0 ? 1 : 0;
        }

        string command = "disasm";
        int idx = 0;
        if (args[0] is "disasm" or "decompile")
        {
            command = args[0];
            idx = 1;
        }

        bool tplHtmlMode = false;
        string? nlsDir = null;
        var positional = new List<string>();

        while (idx < args.Length)
        {
            string arg = args[idx++];
            switch (arg)
            {
                case "-h":
                case "--help":
                    PrintUsage();
                    return 0;

                case "--tpl-html":
                    tplHtmlMode = true;
                    break;

                case "--nls":
                    if (idx >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --nls requires a directory path.");
                        return 1;
                    }
                    nlsDir = args[idx++];
                    break;

                default:
                    if (arg.StartsWith('-'))
                    {
                        Console.Error.WriteLine($"Error: unknown option '{arg}'.");
                        return 1;
                    }
                    positional.Add(arg);
                    break;
            }
        }

        if (positional.Count == 0)
        {
            PrintUsage();
            return 1;
        }

        string inputPath = positional[0];
        string? functionName = positional.Count > 1 ? positional[1] : null;

        try
        {
            return command switch
            {
                "disasm" => RunDisasm(inputPath, functionName),
                "decompile" => RunDecompile(inputPath, functionName, tplHtmlMode, nlsDir),
                _ => throw new ArgumentException($"Unknown command '{command}'."),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static int RunDisasm(string inputPath, string? functionName)
    {
        if (Directory.Exists(inputPath))
        {
            if (functionName is not null)
            {
                throw new ArgumentException("Function filter cannot be used with directory input.");
            }

            return RunBatchDisasm(inputPath);
        }

        var file = YaplFile.Load(inputPath);
        if (functionName is null)
        {
            YaplDisassembler.DisassembleAll(file, Console.Out);
        }
        else
        {
            YaplDisassembler.DisassembleFunction(file, functionName, Console.Out);
        }

        return 0;
    }

    private static int RunDecompile(string inputPath, string? functionName, bool tplHtmlMode, string? nlsDir)
    {
        NlsStringResolver? nls = nlsDir is not null ? NlsStringResolver.LoadDirectory(nlsDir) : null;
        var emitOptions = new YaplEmitOptions(
            TplHtmlMode: tplHtmlMode,
            ResolveLocalization: nls is not null ? nls.Resolve : null);

        if (Directory.Exists(inputPath))
        {
            if (functionName is not null)
            {
                throw new ArgumentException("Function filter cannot be used with directory input.");
            }

            return RunBatchDecompile(inputPath, emitOptions);
        }

        var file = YaplFile.Load(inputPath);
        if (functionName is null)
        {
            var decompiled = YaplDecompiler.Decompile(file);
            YaplEmitter.Emit(decompiled, Console.Out, emitOptions);
        }
        else
        {
            var fn = YaplDecompiler.DecompileFunction(file, functionName);
            YaplEmitter.EmitFunction(fn, isTpl: false, Console.Out, emitOptions);
        }

        return 0;
    }

    private static int RunBatchDisasm(string directoryPath)
    {
        var files = FindYaplBinaries(directoryPath);
        int ok = 0;
        int failed = 0;
        var sw = Stopwatch.StartNew();

        foreach (string path in files)
        {
            string rel = Path.GetRelativePath(directoryPath, path);
            try
            {
                var file = YaplFile.Load(path);
                using var sink = new StringWriter();
                YaplDisassembler.DisassembleAll(file, sink);
                ok++;
            }
            catch (Exception ex)
            {
                failed++;
                Console.Error.WriteLine($"FAIL {rel}: {ex.Message}");
            }
        }

        sw.Stop();
        Console.Error.WriteLine($"Disassembled {ok}/{files.Count} files ({failed} failed) in {sw.Elapsed.TotalSeconds:F3}s");
        return failed == 0 ? 0 : 1;
    }

    private static int RunBatchDecompile(string directoryPath, YaplEmitOptions emitOptions)
    {
        var files = FindYaplBinaries(directoryPath);
        int ok = 0;
        int failed = 0;
        int totalFuncs = 0;
        int funcsWithGoto = 0;
        int totalGotos = 0;
        int uncoveredFuncs = 0;
        int totalUncovered = 0;
        var sw = Stopwatch.StartNew();

        foreach (string path in files)
        {
            string rel = Path.GetRelativePath(directoryPath, path);
            try
            {
                var file = YaplFile.Load(path);
                var decompiled = YaplDecompiler.Decompile(file);
                using var sink = new StringWriter();
                YaplEmitter.Emit(decompiled, sink, emitOptions);

                foreach (var fn in decompiled.Functions)
                {
                    totalFuncs++;
                    if (fn.UnstructuredJumpCount > 0)
                    {
                        funcsWithGoto++;
                        totalGotos += fn.UnstructuredJumpCount;
                    }
                    if (fn.UncoveredReachableBlocks > 0)
                    {
                        uncoveredFuncs++;
                        totalUncovered += fn.UncoveredReachableBlocks;
                        Console.Error.WriteLine($"WARN {rel}::{fn.Name}: {fn.UncoveredReachableBlocks} uncovered reachable block(s)");
                    }
                }
                ok++;
            }
            catch (Exception ex)
            {
                failed++;
                Console.Error.WriteLine($"FAIL {rel}: {ex.Message}");
            }
        }

        sw.Stop();
        Console.Error.WriteLine(
            $"Decompiled {ok}/{files.Count} files ({totalFuncs} functions, {failed} failed; " +
            $"{funcsWithGoto} with goto [{totalGotos} gotos], {uncoveredFuncs} with uncovered blocks [{totalUncovered}]) in {sw.Elapsed.TotalSeconds:F3}s");
        return failed == 0 ? 0 : 1;
    }

    internal static List<string> FindYaplBinaries(string directoryPath)
    {
        var results = new List<string>();
        Span<byte> magic = stackalloc byte[4];

        foreach (string path in Directory.EnumerateFiles(directoryPath, "*", SearchOption.AllDirectories))
        {
            using var fs = File.OpenRead(path);
            if (fs.Read(magic) == 4 &&
                magic[0] == (byte)'Y' &&
                magic[1] == (byte)'a' &&
                magic[2] == (byte)'p' &&
                magic[3] == (byte)'l')
            {
                results.Add(path);
            }
        }

        results.Sort(StringComparer.Ordinal);
        return results;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine("Usage:");
        Console.Error.WriteLine("  yapldis <file> [function]                          Disassemble a YAPL/TPL file");
        Console.Error.WriteLine("  yapldis disasm <file|dir> [function]               Disassemble a file or verify a directory");
        Console.Error.WriteLine("  yapldis decompile <file|dir> [function] [options]  Decompile a file or verify a directory");
        Console.Error.WriteLine();
        Console.Error.WriteLine("Decompile options:");
        Console.Error.WriteLine("  --tpl-html        Emit TPL files as HTML interleaved with <?yapl ... ?> blocks");
        Console.Error.WriteLine("  --nls <dir>       Annotate str:get() calls using *.yapls files from <dir>");
    }
}
