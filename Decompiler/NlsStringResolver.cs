namespace YaplDis.Decompiler;

/// <summary>
/// Loads ADB YAPL localization files (*.yapls, plain-text key=value pairs)
/// so str:get("module.key") calls can be annotated with their localized string values.
/// </summary>
public sealed class NlsStringResolver
{
    private readonly Dictionary<string, string> _entries = new(StringComparer.Ordinal);

    public int Count => _entries.Count;

    public static NlsStringResolver LoadDirectory(string directoryPath)
    {
        var resolver = new NlsStringResolver();
        if (!Directory.Exists(directoryPath))
        {
            throw new DirectoryNotFoundException($"NLS directory not found: {directoryPath}");
        }

        foreach (string path in Directory.EnumerateFiles(directoryPath, "*.yapls", SearchOption.TopDirectoryOnly))
        {
            string module = Path.GetFileNameWithoutExtension(path);
            foreach (string rawLine in File.ReadLines(path))
            {
                string line = rawLine.TrimEnd('\r');
                int eq = line.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                string key = line[..eq].Trim();
                string val = line[(eq + 1)..];
                if (key.Length > 0)
                {
                    resolver._entries[$"{module}.{key}"] = val;
                }
            }
        }

        return resolver;
    }

    public string? Resolve(string fullKey) =>
        _entries.TryGetValue(fullKey, out string? value) ? value : null;
}
