import {createHash} from 'node:crypto';

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_ENTRIES = 8192;
const EXTENDED_INDEX = 0xffff;
const NOBITS = 8;
const STRTAB = 3;
const NULL_SECTION = 0;
const elfMagic = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);

function bounds(bytes, offset, size) {
  if (offset > BigInt(bytes.length) || size > BigInt(bytes.length) - offset) throw Error('ELF range falls outside the artifact');
  return Number(offset);
}

// Parses headers as data. Addresses remain decimal strings to preserve 64-bit precision.
export function inspectElfArtifact(input) {
  if (!(input instanceof Uint8Array) || input.byteLength > MAX_BYTES) throw Error('ELF byte budget exceeded');
  const bytes = Buffer.from(input);
  if (bytes.length < 16 || !bytes.subarray(0, 4).equals(elfMagic)) throw Error('ELF identification required');
  const elfClass = bytes[4], encoding = bytes[5];
  if (![1, 2].includes(elfClass) || ![1, 2].includes(encoding) || bytes[6] !== 1) throw Error('Unsupported ELF identification');
  const large = elfClass === 2;
  const size = large ? 64 : 52;
  const programSize = large ? 56 : 32;
  const sectionSize = large ? 64 : 40;
  bounds(bytes, 0n, BigInt(size));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const littleEndian = encoding === 1;
  const u16 = offset => view.getUint16(offset, littleEndian);
  const u32 = offset => view.getUint32(offset, littleEndian);
  const word = offset => large ? view.getBigUint64(offset, littleEndian) : BigInt(u32(offset));
  const string = value => value.toString(10);
  const trailing = large ? 52 : 40;
  if (u32(20) !== 1 || u16(trailing) !== size) throw Error('Invalid ELF header version or size');
  const programOffset = word(large ? 32 : 28);
  const sectionOffset = word(large ? 40 : 32);
  const programEntrySize = u16(trailing + 2), sectionEntrySize = u16(trailing + 6);
  let programCount = u16(trailing + 4), sectionCount = u16(trailing + 8), stringsIndex = u16(trailing + 10);
  if (!sectionOffset && (sectionCount || stringsIndex || programCount === EXTENDED_INDEX)) {
    throw Error('ELF section header table missing');
  }
  if (sectionOffset) {
    if (sectionOffset < BigInt(size) || sectionEntrySize !== sectionSize) throw Error('Invalid ELF section table');
    const first = bounds(bytes, sectionOffset, BigInt(sectionSize));
    if (u32(first + 4) !== NULL_SECTION) throw Error('ELF section zero is not null');
    if (!sectionCount) {
      const extended = word(first + (large ? 32 : 20));
      if (extended < 1n || extended > BigInt(MAX_ENTRIES)) throw Error('ELF section budget exceeded');
      sectionCount = Number(extended);
    }
    if (stringsIndex === EXTENDED_INDEX) stringsIndex = u32(first + (large ? 40 : 24));
    if (programCount === EXTENDED_INDEX) programCount = u32(first + (large ? 44 : 28));
  }
  if (programCount > MAX_ENTRIES || sectionCount > MAX_ENTRIES) throw Error('ELF table budget exceeded');
  if (programCount && (programOffset < BigInt(size) || programEntrySize !== programSize)) throw Error('Invalid ELF program table');
  const programsStart = bounds(bytes, programOffset, BigInt(programCount * programSize));
  const sectionsStart = bounds(bytes, sectionOffset, BigInt(sectionCount * sectionSize));
  const sections = [];
  for (let index = 1; index < sectionCount; index++) {
    const start = sectionsStart + index * sectionSize;
    const type = u32(start + 4), offset = word(start + (large ? 24 : 16)), length = word(start + (large ? 32 : 20));
    if (type !== NOBITS && type !== NULL_SECTION) bounds(bytes, offset, length);
    sections.push({
      index, type, nameIndex: u32(start), name: null, fileOffset: string(offset), size: string(length),
      virtualAddress: string(word(start + (large ? 16 : 12))), occupiesFileBytes: type !== NOBITS && type !== NULL_SECTION
    });
  }
  if (stringsIndex) {
    const table = sections[stringsIndex - 1];
    if (table?.type !== STRTAB || BigInt(table.size) > 1024n * 1024n) throw Error('Invalid ELF section name table');
    const start = Number(table.fileOffset);
    const names = bytes.subarray(start, start + Number(table.size));
    if (!names.length || names[0] !== 0 || names.at(-1) !== 0) throw Error('Unterminated ELF section name table');
    let nameBytes = 0;
    for (const section of sections) {
      if (section.nameIndex >= names.length) throw Error('ELF section name offset falls outside string table');
      const end = names.indexOf(0, section.nameIndex);
      const nameLength = end - section.nameIndex;
      nameBytes += nameLength;
      if (nameLength > 4096 || nameBytes > 1024 * 1024) throw Error('ELF section name budget exceeded');
      const name = names.subarray(section.nameIndex, end);
      section.name = name.every(byte => byte >= 32 && byte <= 126) ? name.toString('ascii') : null;
    }
  }
  const programs = [];
  for (let index = 0; index < programCount; index++) {
    const start = programsStart + index * programSize;
    const type = u32(start), offset = word(start + (large ? 8 : 4)), fileSize = word(start + (large ? 32 : 16));
    const memSize = word(start + (large ? 40 : 20));
    if (fileSize) bounds(bytes, offset, fileSize);
    if (type === 1 && memSize < fileSize) throw Error('ELF load segment exceeds its memory size');
    programs.push({
      index, type, flags: u32(start + (large ? 4 : 24)), fileOffset: string(offset), fileSize: string(fileSize),
      memorySize: string(memSize), virtualAddress: string(word(start + (large ? 16 : 8)))
    });
  }
  return {
    schemaVersion: 1, format: 'ELF', artifactSha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length, bits: large ? 64 : 32, byteOrder: littleEndian ? 'LITTLE_ENDIAN' : 'BIG_ENDIAN',
    fileType: u16(16), machine: u16(18), entryPoint: string(word(24)), executed: false, sourceCorrespondence: 'NOT_EVALUATED',
    programHeaderCount: programCount, sectionHeaderCount: sectionCount, programs, sections
  };
}
