module statement_style_test;

import host.style : guardStatements;
import std.stdio : writeln;

void main()
{
    const composed = "bool ok(int a)\n{\n    return a > 0 && a < 9;\n}\n";
    assert(guardStatements(composed).length == 0);
    // Compile-time expansion and variant matching are not guard statements.
    const expanded = "    static if (n == 0)\n        return 0;\n    else\n        return 1;\n"
        ~ "    static foreach (i; 0 .. 3)\n        x[i] = 0;\n    switch (op)\n    {\n    default:\n"
        ~ "        return 0;\n    }\n";
    assert(guardStatements(expanded).length == 0);
    const guarded = "    if (a == 0)\n        return 1;\n    else if (a == 1)\n        return 2;\n"
        ~ "    foreach (i; 0 .. n)\n        total += i;\n    while (n != 0)\n        --n;\n"
        ~ "    for (;;)\n    {\n    }\n    do\n    {\n    }\n    while (false);\n";
    const found = guardStatements(guarded);
    assert(found.length == 7, "if, else if, foreach, while, for, do and the trailing while");
    // Identifiers that merely begin with a keyword are not statements.
    assert(guardStatements("    iffy(a);\n    format(b);\n    done = true;\n").length == 0);
    writeln("PASS guard-statement detection: static and switch excluded, 7 statement forms found");
}
