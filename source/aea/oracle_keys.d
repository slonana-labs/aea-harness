/// Pinned Slonana native HTTP-oracle identities; no executable account is passed.
module aea.oracle_keys;

@safe pure nothrow @nogc:

void oracleProgramKey(ref ubyte[32] key)
{
    key[] = 0x33;
    static foreach (i, ch; "HttpOracle")
        key[i] = ch;
}

void oracleRegistryKey(ref ubyte[32] key)
{
    key[] = 0x44;
    static foreach (i, ch; "HttpOracleReg")
        key[i] = ch;
}
