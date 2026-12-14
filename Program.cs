using System.Text;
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
        int argOffset = 0;
        if (args[0] is "disasm")
        {
            command = args[0];
            argOffset = 1;
        }

        if (args.Length <= argOffset)
        {
            PrintUsage();
            return 1;
        }

        string inputPath = args[argOffset];
        string? functionName = args.Length > argOffset + 1 ? args[argOffset + 1] : null;

        try
        {
            return command switch
            {
                "disasm" => RunDisasm(inputPath, functionName),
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

    private static int RunBatchDisasm(string directoryPath)
    {
        var files = FindYaplBinaries(directoryPath);
        int ok = 0;
        int failed = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();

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
        Console.Error.WriteLine("  yapldis <file> [function]          Disassemble a YAPL/TPL file");
        Console.Error.WriteLine("  yapldis disasm <file|dir> [func]   Disassemble a file or verify a directory");
    }
}
