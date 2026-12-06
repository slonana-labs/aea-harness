module style_test;

import std.conv : to;
import std.file : exists, getcwd, mkdir, readText, rmdirRecurse, tempDir, write;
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
    writeln("PASS malformed-source formatting rejects without changing bytes");
}
