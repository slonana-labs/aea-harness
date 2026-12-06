/// Pinned D formatting and static analysis. Check mode never edits source files.
module host.style;

import std.algorithm : sort;
import std.exception : enforce;
import std.file : SpanMode, dirEntries, exists, readText, write;
import std.path : buildPath;
import std.process : environment, execute;
import std.stdio : writeln;
import std.string : endsWith, split, strip, startsWith;

private string findTool(string variable, string name, string packageName)
{
    const configured = environment.get(variable, "");
    if (configured.length)
    {
        enforce(exists(configured), "Missing " ~ variable ~ " executable: " ~ configured);
        return configured;
    }
    foreach (directory; environment.get("PATH", "").split(":"))
    {
        const candidate = buildPath(directory, name);
        if (exists(candidate))
            return candidate;
    }
    const cached = buildPath(environment.get("HOME"), ".dub", "packages", packageName,
            "0.15.2", packageName, "bin", name);
    enforce(exists(cached), "Install " ~ name ~ " 0.15.2 as described in docs/DEVELOPMENT.md");
    return cached;
}

/// All production, probe, native-test and host-tool D files share one style.
void checkStyle(bool fix)
{
    const formatter = findTool("DFMT", "dfmt", "dfmt");
    const scanner = findTool("DSCANNER", "dscanner", "dscanner");
    foreach (tool; [formatter, scanner])
    {
        const versionResult = execute([tool, "--version"]);
        enforce(versionResult.status == 0 && versionResult.output.strip == "v0.15.2",
                "Style tools must be version 0.15.2: " ~ tool);
    }
    string[] files;
    foreach (directory; ["source", "programs", "probes", "tests", "tools"])
        foreach (entry; dirEntries(directory, SpanMode.depth))
            if (entry.isFile && entry.name.endsWith(".d"))
                files ~= entry.name;
    files.sort;
    string[] dirty;
    foreach (file; files)
    {
        const formatted = execute([formatter, file]);
        enforce(formatted.status == 0, "dfmt failed for " ~ file ~ ": " ~ formatted.output);
        // dfmt 0.15.2 can emit parser diagnostics with status zero. execute
        // combines stderr/stdout; never replace source with diagnostic text.
        enforce(!formatted.output.startsWith(file ~ "("),
                "dfmt parse failure for " ~ file ~ ": " ~ formatted.output);
        if (formatted.output == readText(file))
            continue;
        if (fix)
            write(file, formatted.output);
        else
            dirty ~= file;
    }
    enforce(dirty.length == 0, "Run make format; formatting differs in: " ~ dirty.toString);
    const lint = execute([
        scanner, "--config", "dscanner.ini", "--styleCheck",
        "source", "programs", "probes", "tests", "tools"
    ], maxOutput: 4 * 1024 * 1024);
    enforce(lint.status == 0, "D-Scanner failed:\n" ~ lint.output);
    writeln("PASS dfmt and D-Scanner 0.15.2 across ", files.length, " D files");
}

private string toString(string[] files)
{
    import std.string : join;

    return files.join(", ");
}
