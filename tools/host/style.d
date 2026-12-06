/// Pinned D formatting and static analysis. Check mode never edits source files.
module host.style;

import std.algorithm : canFind, sort;
import std.conv : to;
import std.exception : enforce;
import std.file : SpanMode, dirEntries, exists, readText, write;
import std.path : buildPath;
import std.process : environment, execute;
import std.stdio : writeln;
import std.string : endsWith, join, split, splitLines, strip, startsWith;

/// Per-module ceiling on guard and loop statements in on-chain code. A module
/// without an entry must have none. Entries only go down.
enum statementRatchet = "statement-ratchet.txt";

/// Lines that open an `if`, `else if` or loop statement. Compile-time
/// `static if` and `static foreach` do not count; neither does `switch`.
string[] guardStatements(string text)
{
    string[] found;
    foreach (line; text.splitLines)
    {
        const code = line.strip;
        foreach (keyword; ["if", "else if", "for", "foreach", "foreach_reverse", "while", "do"])
            if (code == keyword || code.startsWith(keyword ~ " ") || code.startsWith(keyword ~ "("))
            {
                found ~= code;
                break;
            }
    }
    return found;
}

private size_t[string] recordedCeilings()
{
    size_t[string] ceilings;
    if (!exists(statementRatchet))
        return ceilings;
    foreach (line; readText(statementRatchet).splitLines)
    {
        const fields = line.strip.split;
        if (fields.length == 2 && !line.startsWith("#"))
            ceilings[fields[1]] = fields[0].to!size_t;
    }
    return ceilings;
}

/// Check mode never edits the ratchet. Fix mode lowers it, never raises it.
private void checkStatementRatchet(const string[] files, bool fix)
{
    const ceilings = recordedCeilings();
    string[] grown, lowered, entries;
    foreach (file; files)
    {
        if (!file.startsWith("source/aea/") && !file.startsWith("programs/"))
            continue;
        const actual = guardStatements(readText(file)).length;
        const ceiling = ceilings.get(file, 0);
        if (actual > ceiling)
            grown ~= file ~ " has " ~ actual.to!string ~ ", ceiling " ~ ceiling.to!string;
        if (actual < ceiling)
            lowered ~= file;
        if (actual != 0)
            entries ~= actual.to!string ~ " " ~ file;
    }
    foreach (file; ceilings.keys.sort)
        if (!files.canFind(file))
            lowered ~= file;
    enforce(grown.length == 0, "New guard or loop statements; compose named steps instead "
            ~ "(docs/DEVELOPMENT.md): " ~ grown.join("; "));
    if (lowered.length == 0)
        return;
    enforce(fix, "Run make format to lower " ~ statementRatchet ~ " for: " ~ lowered.join(", "));
    write(statementRatchet, "# Guard and loop statements allowed per on-chain module. Only lowered, by make format.\n"
            ~ entries.join("\n") ~ "\n");
}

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
    checkStatementRatchet(files, fix);
    writeln("PASS dfmt and D-Scanner 0.15.2 across ", files.length, " D files");
}

private string toString(string[] files)
{
    import std.string : join;

    return files.join(", ");
}
