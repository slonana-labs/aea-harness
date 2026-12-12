/// Base58 for Solana addresses and hashes.
module host.base58;

import std.exception : enforce;

private enum alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

string encode58(const(ubyte)[] bytes)
{
    uint[] digits = [0];
    foreach (value; bytes)
    {
        uint carry = value;
        foreach (ref digit; digits)
        {
            carry += digit * 256;
            digit = carry % 58;
            carry /= 58;
        }
        while (carry)
        {
            digits ~= carry % 58;
            carry /= 58;
        }
    }
    string result;
    size_t zeroes;
    while (zeroes < bytes.length && bytes[zeroes] == 0)
    {
        result ~= '1';
        ++zeroes;
    }
    if (zeroes != bytes.length)
        foreach_reverse (digit; digits)
            result ~= alphabet[digit];
    return result;
}

ubyte[] decode58(string text)
{
    enforce(text.length >= 32 && text.length <= 44, "invalid public key/base58 hash length");
    auto bytes = new ubyte[32];
    foreach (ch; text)
    {
        uint carry = 58;
        foreach (i, candidate; alphabet)
            if (ch == candidate)
                carry = cast(uint) i;
        enforce(carry < 58, "invalid base58 digit");
        foreach_reverse (ref value; bytes)
        {
            carry += cast(uint) value * 58;
            value = cast(ubyte) carry;
            carry >>= 8;
        }
        enforce(carry == 0, "base58 key overflow");
    }
    enforce(encode58(bytes) == text, "noncanonical base58 key");
    return bytes;
}
