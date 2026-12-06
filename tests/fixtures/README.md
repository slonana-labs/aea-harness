# Independent reference corpus

`reference.zip` contains the exact TSV fixtures used by commit `3feabac`:

| File | Cases | SHA-256 |
|---|---:|---|
| aggregate.tsv | 536 | `1652b08afa803c6e9c1fda07462c8b8a88aae103a1b05325b073b41d6a59cf55` |
| protocol-native.tsv | 309 | `e11a0ed5a9928d896896514aabfd672a6184cbbd71f47d33f82856b0fa390345` |
| protocol-sbf.tsv | 243 | `36574100fe29536e82a8221d1f7ba4b683c114d5f4ab6a0b80e3d72856a87da6` |

The archive SHA-256 is
`8e4518076405100ae157ced1195029a3ceca7b24a82f2503ab83485dde4f321b`.
The D command runner verifies the archive and each expanded file before testing.
`make fixtures` writes inspectable TSV files under `build/fixtures/`.

These expected bytes were generated independently of the production D codecs and
preserved unchanged across the tooling migration. The archive contains data only.
No JavaScript or Rust executable, source, package or tool is required to use it.
Keep these reference cases immutable; add new cases in D or as separately reviewed
data with their own provenance. Do not generate expected outputs by invoking the
implementation being tested.

Aggregate rows contain name, input hex, numeric status and output hex. Native
protocol rows add a kind column first. SBF protocol rows contain name, complete
loader input, status, return hex, mutation offset and replacement bytes. An empty
hex value is `-`. Each successful protocol run must match the full input postimage;
all bytes outside the declared replacement must remain unchanged.
