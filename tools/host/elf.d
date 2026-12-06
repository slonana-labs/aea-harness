/// Strict ELF profile for the harness's SBF v0 artifacts. Not a chain verifier.
module host.elf;
import std.exception : enforce;
import std.algorithm : sort, canFind;
import std.string : indexOf, join;
import std.conv : to;

ulong readLE(const(ubyte)[] bytes, size_t at, size_t width)
{
    enforce(width <= 8, "integer width exceeds 64 bits");
    enforce(at <= bytes.length, "integer offset outside input");
    enforce(width <= bytes.length - at, "truncated integer");
    ulong result;
    foreach (i; 0 .. width)
        result |= cast(ulong) bytes[at + i] << (8 * i);
    return result;
}

void writeLE(ubyte[] bytes, size_t at, ulong value, size_t width)
{
    enforce(width <= 8, "integer width exceeds 64 bits");
    enforce(at <= bytes.length, "integer offset outside output");
    enforce(width <= bytes.length - at, "short write");
    foreach (i; 0 .. width)
        bytes[at + i] = cast(ubyte)(value >> (8 * i));
}

ubyte[] little(ulong value, size_t width = 8)
{
    auto outBytes = new ubyte[width];
    writeLE(outBytes, 0, value, width);
    return outBytes;
}

string cString(const(ubyte)[] bytes, size_t at)
{
    enforce(at < bytes.length, "string offset out of range");
    const rest = cast(const(char)[]) bytes[at .. $];
    const end = rest.indexOf('\0');
    enforce(end >= 0, "unterminated string");
    return rest[0 .. end].idup;
}

struct Section
{
    string name;
    uint type;
    ulong flags, address;
    size_t offset, size;
    uint link;
    ulong entrySize;
}

struct ElfImage
{
    ubyte[] bytes;
    Section[] sections;
    Section text;
    size_t entry;
    string[size_t] syscalls; // unrelocated call-site byte offset within text
    string[] imports;
    bool[] starts;
    const(ubyte)[] data(Section s) const
    {
        enforce(s.offset <= bytes.length && s.size <= bytes.length - s.offset, "section outside ELF");
        return bytes[s.offset .. s.offset + s.size];
    }
}

ElfImage inspectElf(const(ubyte)[] bytes, string[] allowed = ["sol_set_return_data"])
{
    enforce(bytes.length >= 64 && bytes.length <= 64 * 1024 * 1024, "ELF size");
    enforce(bytes[0 .. 6] == [127, 69, 76, 70, 2, 1], "ELF64 little-endian required");
    enforce(readLE(bytes, 16, 2) == 3, "ET_DYN required");
    enforce(readLE(bytes, 18, 2) == 263, "SBF architecture required");
    enforce(readLE(bytes, 48, 4) == 0, "SBF v0 required");
    const sectionOffset = readLE(bytes, 40, 8), count = readLE(bytes, 60, 2);
    enforce(count > 0 && readLE(bytes, 58, 2) == 64, "section table shape");
    enforce(sectionOffset <= bytes.length, "section table offset");
    enforce(count <= (bytes.length - sectionOffset) / 64, "truncated section table");
    ElfImage image;
    image.bytes = bytes.dup;
    foreach (i; 0 .. count)
    {
        const p = cast(size_t) sectionOffset + 64 * i;
        image.sections ~= Section(null, cast(uint) readLE(bytes, p + 4, 4), readLE(bytes, p + 8, 8),
                readLE(bytes, p + 16, 8), cast(size_t) readLE(bytes, p + 24, 8),
                cast(size_t) readLE(bytes, p + 32, 8), cast(uint) readLE(bytes, p + 40, 4), readLE(bytes,
                p + 56, 8));
    }
    const namesIndex = readLE(bytes, 62, 2);
    enforce(namesIndex < count, "section names");
    auto names = image.data(image.sections[namesIndex]);
    foreach (i, ref s; image.sections)
    {
        s.name = cString(names, cast(size_t) readLE(bytes, cast(size_t) sectionOffset + 64 * i, 4));
        enforce(!(s.type == 8 && s.size), "mutable NOBITS section");
        if (s.size && (s.flags & 1))
        {
            switch (s.name)
            {
            case ".dynamic":
            case ".data.rel.ro":
                break;
            default:
                throw new Exception("writable section: " ~ s.name);
            }
        }
        if (s.type != 8)
            image.data(s);
        enforce(s.type != 4 || s.size == 0, "RELA relocations unsupported");
        if (s.name == ".text")
            image.text = s;
    }
    const entryFound = loadSymbols(image);
    image.imports.sort();
    allowed.sort();
    enforce(image.imports == allowed, "unexpected imports: found [" ~ image.imports.join(
            ", ")
            ~ "]; expected [" ~ allowed.join(", ") ~ "]");
    const entryAddress = readLE(bytes, 24, 8);
    enforce(entryFound, "entrypoint symbol missing");
    enforce(image.text.size > 0 && image.text.size % 8 == 0, "text size/alignment");
    enforce(entryAddress >= image.text.address, "entrypoint before text");
    enforce(entryAddress - image.text.address < image.text.size, "entrypoint outside text");
    image.entry = cast(size_t)(entryAddress - image.text.address);
    auto code = image.data(image.text);
    image.starts.length = code.length / 8;
    for (size_t p; p < code.length; p += 8)
    {
        image.starts[p / 8] = true;
        enforce(code[p] != 0x8d, "indirect calls unsupported");
        if (code[p] == 0x18)
        {
            enforce(p + 16 <= code.length && code[p + 8] == 0, "LDDW continuation");
            p += 8;
        }
    }
    enforce(image.entry % 8 == 0 && image.starts[image.entry / 8], "entry alignment");
    foreach (s; image.sections)
        if (s.type == 9 && s.size)
        {
            enforce(s.entrySize == 16 && s.size % 16 == 0, "relocation table shape");
            enforce(s.link < count, "relocation symbol table");
            auto rel = image.data(s), symbols = image.data(image.sections[s.link]);
            const stringIndex = image.sections[s.link].link;
            enforce(stringIndex < count, "relocation strings");
            auto strings = image.data(image.sections[stringIndex]);
            for (size_t p; p < rel.length; p += 16)
            {
                const address = readLE(rel, p, 8), info = readLE(rel, p + 8, 8), symbol = info >> 32;
                enforce(cast(uint) info == 10, "unsupported relocation; explicit executable proof required");
                enforce(address >= image.text.address, "call relocation before text");
                enforce(address - image.text.address < code.length, "call relocation outside text");
                enforce((address - image.text.address) % 8 == 0, "call relocation alignment");
                const offset = cast(size_t)(address - image.text.address);
                enforce(code[offset] == 0x85 && symbol < symbols.length / 24, "call relocation target");
                enforce(readLE(symbols, cast(size_t) symbol * 24 + 6, 2) == 0, "defined-symbol relocation unsupported");
                const name = cString(strings, cast(size_t) readLE(symbols, cast(size_t) symbol * 24, 4));
                enforce(allowed.canFind(name) && !(offset in image.syscalls), "unknown or duplicate relocation");
                image.syscalls[offset] = name;
            }
        }
    return image;
}

private bool loadSymbols(ref ElfImage image)
{
    bool entryFound;
    foreach (s; image.sections)
        if (s.type == 11)
        {
            enforce(s.entrySize == 24 && s.size % 24 == 0, "dynamic symbol shape");
            enforce(s.link < image.sections.length, "dynamic symbol string table");
            auto table = image.data(s), strings = image.data(image.sections[s.link]);
            for (size_t p; p < table.length; p += 24)
            {
                auto name = cString(strings, cast(size_t) readLE(table, p, 4));
                const section = readLE(table, p + 6, 2);
                if (name.length && section == 0)
                {
                    if (!image.imports.canFind(name))
                        image.imports ~= name;
                }
                if (section != 0)
                {
                    enforce(name == "entrypoint" && !entryFound, "unexpected defined dynamic symbol");
                    checkEntrypoint(image, table[p .. p + 24], section);
                    entryFound = true;
                }
            }
        }
    return entryFound;
}

private void checkEntrypoint(ref const ElfImage image, const(ubyte)[] symbol, ulong section)
{
    enforce(symbol[4] == 0x12 && symbol[5] == 0, "entrypoint must be a global default-visible function");
    enforce(section < image.sections.length && image.sections[section].name == ".text",
            "entrypoint symbol must reference text");
    const address = readLE(symbol, 8, 8), size = readLE(symbol, 16, 8);
    enforce(address == readLE(image.bytes, 24, 8), "entrypoint symbol/header mismatch");
    enforce(address >= image.text.address && address - image.text.address < image.text.size,
            "entrypoint symbol outside text");
    enforce(size > 0 && size <= image.text.size - (address - image.text.address),
            "entrypoint symbol extent outside text");
}
