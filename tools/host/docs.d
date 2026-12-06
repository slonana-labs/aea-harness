/// Lightweight local-link, fence and JSON checks; does not render Mermaid.
module host.docs;
import std.file : readText, dirEntries, SpanMode, exists;
import std.path : buildPath, dirName;
import std.regex : matchAll;
import std.string : splitLines, startsWith, endsWith, split;
import std.json : parseJSON;
import std.exception : enforce;
import std.stdio : writeln;

void checkDocs()
{
    string[] files = ["README.md"];
    foreach (entry; dirEntries("docs", SpanMode.shallow))
        if (entry.name.endsWith(".md"))
            files ~= entry.name;
    size_t links, diagrams;
    foreach (file; files)
    {
        const content = readText(file);
        bool fenced;
        string kind, body;
        foreach (line; content.splitLines)
        {
            if (line.startsWith("```"))
            {
                if (fenced)
                {
                    if (kind == "json")
                        parseJSON(body);
                    if (kind == "mermaid")
                    {
                        enforce(body.length > 0, "empty diagram");
                        diagrams++;
                    }
                }
                else
                {
                    kind = line[3 .. $];
                    body = "";
                }
                fenced = !fenced;
            }
            else if (fenced)
                body ~= line ~ "\n";
        }
        enforce(!fenced, file ~ ": unclosed fence");
        foreach (m; matchAll(content, `\[[^\]\n]+\]\(([^)]+)\)`))
        {
            const target = m[1];
            if (target.startsWith("https:") || target.startsWith("http:"))
                continue;
            if (target.startsWith("#"))
                continue;
            const local = target.split("#")[0];
            enforce(exists(buildPath(dirName(file), local)), file ~ ": broken link " ~ target);
            links++;
        }
    }
    foreach (entry; dirEntries("docs/research", SpanMode.shallow))
        if (entry.name.endsWith(".json"))
            parseJSON(readText(entry.name));
    writeln("PASS ", files.length, " Markdown documents, ", links, " local file links, JSON and ",
            diagrams, " Mermaid fences (rendering not performed)");
}
