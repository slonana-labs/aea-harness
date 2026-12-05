import assert from 'node:assert/strict';

/// A structural build gate, not an SBF verifier or execution proof.
export function inspectElf(bytes) {
  assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46', 'ELF magic');
  assert.equal(bytes[4], 2, 'ELF64 required');
  assert.equal(bytes[5], 1, 'little endian required');
  assert.equal(bytes.readUInt16LE(16), 3, 'ET_DYN required');
  assert.equal(bytes.readUInt16LE(18), 0x107, 'SBF machine required');
  assert.equal(bytes.readUInt32LE(48), 0, 'only SBF v0 is supported by this probe');
  const sectionOffset = Number(bytes.readBigUInt64LE(40));
  const sectionSize = bytes.readUInt16LE(58);
  const sectionCount = bytes.readUInt16LE(60);
  assert.equal(sectionSize, 64);
  assert(sectionOffset + sectionCount * sectionSize <= bytes.length);
  const sections = Array.from({ length: sectionCount }, (_, i) => {
    const p = sectionOffset + i * sectionSize;
    return { nameOffset: bytes.readUInt32LE(p), type: bytes.readUInt32LE(p + 4), flags: Number(bytes.readBigUInt64LE(p + 8)), address: Number(bytes.readBigUInt64LE(p + 16)), offset: Number(bytes.readBigUInt64LE(p + 24)), size: Number(bytes.readBigUInt64LE(p + 32)), link: bytes.readUInt32LE(p + 40), entrySize: Number(bytes.readBigUInt64LE(p + 56)) };
  });
  function sectionData(s) {
    assert(s && s.offset + s.size <= bytes.length, 'section outside file');
    return bytes.subarray(s.offset, s.offset + s.size);
  }
  function string(data, offset) {
    const end = data.indexOf(0, offset);
    assert(end >= offset, 'unterminated ELF string');
    return data.toString('utf8', offset, end);
  }
  const names = sectionData(sections[bytes.readUInt16LE(62)]);
  for (const s of sections) {
    s.name = string(names, s.nameOffset);
    assert(!(s.type === 8 && s.size), 'NOBITS/mutable globals forbidden');
    if (s.size && (s.flags & 1)) assert(['.dynamic', '.data.rel.ro'].includes(s.name), 'unexpected writable section: ' + s.name);
  }
  const imports = new Set();
  let entrypoint = false;
  for (const s of sections.filter(s => s.type === 11)) {
    assert.equal(s.entrySize, 24);
    const names = sectionData(sections[s.link]);
    const table = sectionData(s);
    for (let p = 0; p < table.length; p += 24) {
      const name = string(names, table.readUInt32LE(p));
      const sectionIndex = table.readUInt16LE(p + 6);
      if (name && sectionIndex === 0) imports.add(name);
      if (name === 'entrypoint' && sectionIndex !== 0 && (table[p + 4] & 15) === 2) entrypoint = true;
    }
  }
  assert(entrypoint, 'defined dynamic entrypoint required');
  assert.deepEqual([...imports].sort(), ['sol_set_return_data'], 'unexpected imports');
  const textSection = sections.find(s => s.name === '.text');
  const code = sectionData(textSection);
  assert.equal(code.length % 8, 0, 'unaligned SBF text');
  const entry = Number(bytes.readBigUInt64LE(24));
  assert(entry >= textSection.address && entry < textSection.address + code.length, 'entry outside text');
  let instructions = 0;
  for (let p = 0; p < code.length; p += 8) {
    ++instructions;
    assert.notEqual(code[p], 0x8d, 'indirect calls forbidden');
    if (code[p] === 0x18) { assert(p + 16 <= code.length); p += 8; }
  }
  return { bytes: bytes.length, textBytes: code.length, instructionSlots: code.length / 8, instructions, imports: [...imports], mutableGlobals: false, indirectCalls: false };
}
