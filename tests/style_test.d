module style_test;

import std.conv : to;
import std.file : exists, getcwd, mkdir, readText, remove, rmdirRecurse, tempDir, write;
import std.path : buildPath;
import std.process : execute, thisProcessID;
import std.stdio : writeln;
import std.algorithm : canFind;

void main()
{
    const runner = buildPath(getcwd(), "build", "aea-tool");
    const directory = buildPath(tempDir(), "aea-formatter-regression-" ~ to!string(thisProcessID));
    assert(!exists(directory), "test directory already exists");
    mkdir(directory);
    scope (exit)
        rmdirRecurse(directory);
    foreach (name; ["source", "programs", "probes", "tests", "tools"])
        mkdir(buildPath(directory, name));
    const file = buildPath(directory, "source", "broken.d");
    const original = "module broken;\nvoid main() { foreach (byte; [1]) {} }\n";
    write(file, original);
    const result = execute([runner, "format"], workDir: directory);
    assert(result.status != 0 && result.output.canFind("dfmt parse failure"), result.output);
    assert(readText(file) == original, "formatter diagnostics must never overwrite source");
    remove(file);
    write(buildPath(directory, "dscanner.ini"), readText("dscanner.ini"));
    write(buildPath(directory, ".editorconfig"), readText(".editorconfig"));
    const crowded = buildPath(directory, "source", "crowded.d");
    string source = "module crowded;\n\nvoid reject(int value)\n{\n";
    foreach (i; 0 .. 60)
        source ~= "    if (value == " ~ to!string(i) ~ ")\n        return;\n";
    source ~= "}\n";
    write(crowded, source);
    const formatted = execute([runner, "format"], workDir: directory);
    assert(formatted.status != 0 && formatted.output.canFind("Cyclomatic complexity"), formatted
            .output);
    const before = readText(crowded);
    const linted = execute([runner, "lint"], workDir: directory);
    assert(linted.status != 0 && linted.output.canFind("Cyclomatic complexity"), linted.output);
    assert(readText(crowded) == before, "lint must not modify source");
    writeln("PASS malformed-source preservation and function-complexity rejection");
}
