import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import {inspectElfArtifact} from '../src/elf-artifact.js';

function bigEndianObject() {
  const bytes = Buffer.alloc(52);
  bytes.set([0x7f, 0x45, 0x4c, 0x46, 1, 2, 1]);
  bytes.writeUInt16BE(1, 16);
  bytes.writeUInt16BE(20, 18);
  bytes.writeUInt32BE(1, 20);
  bytes.writeUInt16BE(52, 40);
  return bytes;
}

test('ELF header decoding preserves byte order and refuses invalid table ranges', () => {
  const bytes = bigEndianObject();
  const artifact = inspectElfArtifact(bytes);
  assert.equal(artifact.bits, 32);
  assert.equal(artifact.byteOrder, 'BIG_ENDIAN');
  assert.equal(artifact.machine, 20);
  assert.equal(artifact.executed, false);
  assert.equal(artifact.sectionHeaderCount, 0);
  bytes.writeUInt32BE(0xffffffff, 32);
  bytes.writeUInt16BE(40, 46);
  assert.throws(() => inspectElfArtifact(bytes), /outside the artifact/);
  assert.throws(() => inspectElfArtifact(bytes.subarray(0, 10)), /ELF identification/);
});

test('ELF metadata agrees with readelf on an actual Linux executable', {skip: process.platform !== 'linux' || process.env.TESTLAB_ELF_REFERENCE !== '1'}, async () => {
  const path = '/bin/ls';
  const input = await readFile(path);
  const header = execFileSync('readelf', ['--file-header', '--wide', path], {encoding: 'utf8', env: {...process.env, LC_ALL: 'C'}});
  const artifact = inspectElfArtifact(input);
  assert.equal(artifact.artifactSha256, createHash('sha256').update(input).digest('hex'));
  assert.equal(artifact.bits, Number(header.match(/Class:\s+ELF(32|64)/)[1]));
  assert.equal(artifact.programHeaderCount, Number(header.match(/Number of program headers:\s+(\d+)/)[1]));
  assert.equal(artifact.sectionHeaderCount, Number(header.match(/Number of section headers:\s+(\d+)/)[1]));
  assert.equal(artifact.entryPoint, BigInt(header.match(/Entry point address:\s+(0x[0-9a-f]+)/)[1]).toString(10));
  assert.equal(artifact.programs.some(segment => segment.type === 1 && segment.fileSize !== '0'), true);
  assert.equal(artifact.sections.some(section => section.name === '.text' && section.occupiesFileBytes), true);
  assert.equal(artifact.sourceCorrespondence, 'NOT_EVALUATED');
});
