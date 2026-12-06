# Bounded JSON for untrusted descriptions

[json.d](../source/aea/json.d) and [json_unicode.d](../source/aea/json_unicode.d)
provide a pure, allocation-free syntax boundary for AEA return data. The parser
returns `Result!JsonView`; failure replaces any earlier successful result. It
performs no CPI, account write, clock read or capability admission.

The grammar follows [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259), with a
stricter application profile: duplicate object keys and unpaired surrogate escapes
are rejected. A byte-order mark, comments and trailing commas are rejected too.
Exactly one value may appear, surrounded only by JSON whitespace.

```mermaid
flowchart TB
    Reply["Producer-bound return data: at most 1,024 bytes"] --> Parse["Pure JSON parser"]
    Parse --> Grammar["Explicit container-state matching"]
    Grammar --> Unicode["Validate UTF-8 and escaped Unicode scalars"]
    Unicode --> Keys["Compare decoded keys within each object"]
    Keys --> Limits{"Byte, depth, token and work limits?"}
    Limits -- Exceeded --> Error["Error result; no usable token tape"]
    Limits -- Within limits --> View["Borrowed text plus owned token tape"]
    View --> Read["Exact integers, decoded strings and field lookup"]
    Read -. Required next boundary .-> Schema["Typed descriptor and account-role admission"]
    Schema -. Required .-> Identity["Executable identity, policy and economic checks"]
    Identity -. Required .-> Capability["Owned admitted capability"]
```

## Resource profile

| Bound | Limit | Meaning |
|---|---:|---|
| Input | 1,024 bytes | Includes leading/trailing whitespace and escaped spelling |
| Open containers | 8 | Objects and arrays share one explicit stack; no recursive descent |
| Tokens | 163 | Containers, keys and scalar values each consume one token |
| Key comparison work | 256 scalar pairs | Shared across the document; exhaustion is an explicit limit error |
| Internal token representation | 6 bytes | Packed kind and byte span, parent index and next sibling/subtree index |
| Heap | None | Owned tape and temporary parser scratch are bounded local storage |

The 32-bit decoded-key hash is only a comparison filter. Equal hashes trigger an
exact Unicode-scalar comparison; they never prove equality. Tests deliberately
construct distinct two-scalar keys with identical hashes. The work allowance
prevents those collisions from turning duplicate detection into unbounded gas
consumption. A sufficiently expensive valid JSON document may therefore be
rejected by this bounded profile. It is not silently truncated or partially
admitted. Long shared prefixes without hash collisions remain supported.

Parser state and hash scratch are separate bounded aggregates to fit the current
D/SBF backend. Each owns or borrows only local memory. The parser's scratch slice
never escapes into the result. The 163-token tape occupies 978 bytes, keeping
the complete result within its compile-time 1 KiB bound (1,024 bytes with the
pinned compiler). A 164th token fails explicitly; increasing capacity further
requires a different representation or result layout. Internal byte offsets use
11 bits each, enough for the inclusive 1,024-byte boundary; the public node view
retains 16-bit offsets. Token indices fit in one byte, with 255 reserved for no parent. Packing
is internal memory layout, not a change to a published wire format. Source order
is retained, including the encoding order of a tool's `p` fields. The 30-tool
harness index consumes 161 tokens in 971 bytes; publication/consumption tests
require every published document to parse. The index retains its canonical MCP
fields. Future catalog growth must satisfy both the byte and token limits;
meeting the return-data byte ceiling alone does not establish parseability.

## Text and number semantics

Raw UTF-8 must use the shortest encoding of a Unicode scalar. Surrogate code
points, invalid continuation bytes and values above `U+10FFFF` are rejected.
Escaped high surrogates require a valid low-surrogate partner. Legal escaped
controls, including `\u0000`, are decoded; a schema must separately reject controls
in names or other restricted fields.

Duplicate detection compares decoded keys within the same object. Thus `fee` and
`\u0066ee` collide, as do literal UTF-8 and their equivalent Unicode escapes.
Reusing a key in a different nested object is allowed. Comparison performs no
case folding or Unicode normalization. A schema must match its permitted field
names exactly rather than accepting visually similar names.

The syntax parser accepts the complete JSON number grammar. Integer accessors
accept only integral decimal spellings and use checked 64-bit arithmetic:

| Reader | Accepted | Rejected |
|---|---|---|
| `unsignedNumber` | `0` through `18446744073709551615` | Negative values, `-0`, fractions, exponents, strings and overflow |
| `signedNumber` | `-9223372036854775808` through `9223372036854775807` | Fractions, exponents, strings and overflow |
| `booleanValue` | JSON `true` or `false` | Numbers and strings, including `0`, `1` and `"true"` |
| `stringValue` | Valid string/key tokens decoded to UTF-8 | Wrong types, malformed backing text, short or overlapping destinations |

No floating-point conversion or implicit coercion occurs. A syntactically valid
number may exceed the integer readers' range; parsing succeeds and conversion
fails explicitly. Decimal strings used by descriptor fees or oracle IDs need an
explicit schema conversion, not automatic string-to-number coercion.

## Borrowing and accessors

`JsonView` owns its token tape and borrows the caller's bytes. Those bytes must
remain unchanged throughout consumption. Reparse after buffer reuse or any
external CPI. A parsed view is not a durable capability record or an executable
identity commitment. Typed admission must copy approved fields into bounded owned
records and bind the original descriptor digest before any external action.

`member` searches direct object members, skipping nested subtrees. It compares
decoded keys against ASCII schema names. Literal lookups such as
`member!"fee"(view, objectIndex, outputIndex)` construct immediate stack bytes,
avoiding runtime string-literal pointers in the SBF profile. Missing fields return
`missing` and reset the output index. Unknown fields remain available in the tape
for a later schema's rejection or extension policy.

Numeric/boolean readers clear their scalar output on error. String extraction
first validates and sizes the complete decoded value, then writes it. Short or
overlapping output leaves destination bytes unchanged and reports zero written
bytes. Overlap with any borrowed input bytes is rejected. Decoded output is
length-delimited; embedded NUL is not a terminator.

| Status | Meaning |
|---:|---|
| `0` | Syntax or requested typed read succeeded |
| `760` | Malformed structure, number grammar, truncation or trailing data |
| `761` | Invalid string escape, UTF-8 or surrogate sequence |
| `762` | Duplicate decoded object key |
| `763` | Input, depth, token or comparison-work bound exceeded |
| `764` | Wrong type or non-integral numeric spelling |
| `765` | Integer range overflow |
| `766` | Insufficient destination capacity |
| `767` | Output overlaps borrowed JSON bytes |
| `768` | Requested object field is absent |

## Evidence and admission work

The [native suite](../tests/json_test.d) checks error/result replacement, nested
field lookup, integer boundaries, output guards and overlap, plus compatibility
with the harness's own MCP documents. [Independent fixtures](../tools/host/json_fixtures.d)
cover every single string byte, legal/illegal Unicode boundaries, malformed and
truncated documents, token/depth/input boundaries, escaped duplicate names,
exact token spans and generated hash collisions. Both zero and `0xa5` stack fills
run through the [compiled probe](../probes/json_entry.d).

The native suite passes 1,010 checks, and compiled execution passes 1,944 cases.
The largest observed execution uses 158,356 D-VM instructions under the unchanged
200,000 ceiling. These are local interpreter measurements, not chain CU quotes.

[Build](research/json-build.json) and [execution](research/json-execution.json)
receipts bind the parser to source hashes and the compiled artifact. The probe
exposes test queries; it is not a public harness instruction or descriptor
admission endpoint. The [descriptor normalizer](DESCRIPTORS.md) consumes this
boundary to produce owned typed claims and reject conflicting `p`/`a` layouts.
The [durable list/detail lifecycle](PROBING.md) supplies authenticated observations
and executable commitments. [Capability inventory admission](CAPABILITIES.md)
combines those observations with normalized claims. Account resolution and economic
authorization remain action-admission work.
