using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;

namespace FirewallConsole;

/// <summary>
/// Restores the real on-disk capitalization of a file path.
/// Windows event logs and the firewall audit report kernel paths in lower case
/// (\device\harddiskvolume3\program files\...), so a path taken from them would otherwise be
/// saved as "D:\program files\...". Paths that do not exist (any more) are returned unchanged.
/// </summary>
public static class PathCasing
{
    private static readonly ConcurrentDictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly char[] Wildcards = { '*', '?' };

    public static string Fix(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return path ?? string.Empty;

        path = path.Trim();

        // Only plain absolute drive paths (D:\...). Anything else (UNC, %SystemRoot%\..., "System") is left alone.
        if (path.Length < 3 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\') return path;

        if (Cache.TryGetValue(path, out var cached)) return cached;

        string fixedPath = Resolve(path);
        Cache[path] = fixedPath;
        return fixedPath;
    }

    private static string Resolve(string path)
    {
        try
        {
            var parts = path.Substring(3).Split('\\', StringSplitOptions.RemoveEmptyEntries);
            string current = char.ToUpperInvariant(path[0]) + @":\";

            foreach (var part in parts)
            {
                if (part.IndexOfAny(Wildcards) >= 0) return path;

                var parent = new DirectoryInfo(current);
                FileSystemInfo? match = null;
                foreach (var entry in parent.EnumerateFileSystemInfos(part))
                {
                    // Prefer the entry whose real name equals the requested one (ignoring case);
                    // a short 8.3 name such as PROGRA~1 resolves to its long name.
                    if (match == null || string.Equals(entry.Name, part, StringComparison.OrdinalIgnoreCase))
                    {
                        match = entry;
                        if (string.Equals(entry.Name, part, StringComparison.OrdinalIgnoreCase)) break;
                    }
                }

                if (match == null) return path;   // does not exist: keep exactly what was given
                current = Path.Combine(current, match.Name);
            }

            return current;
        }
        catch
        {
            return path;
        }
    }
}
