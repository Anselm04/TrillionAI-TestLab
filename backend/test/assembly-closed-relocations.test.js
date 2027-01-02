import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerAssemblyClosedToolchain,observeClosedAssemblyRelocations} from '../src/assembly-closed-relocations.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_SYSTEMS_COMPILERS==='1'||process.env.TESTLAB_ASSEMBLY_NATIVE==='1';
const source=`.data
.globl input_value
.type input_value, @object
.size input_value, 4
input_value:
  .long 7
.text
.globl probe
.type probe, @function
probe:
  movl input_value(%rip), %eax
  addl $3, %eax
  ret
.size probe, .-probe
.section .note.GNU-stack,"",@progbits
`;
const req=(source,pin)=>({source,path:'fixture.s',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual GNU assembler, ELF symbols and disassembly prove scoped source-linked relocation and register widths',{skip:!enabled},async()=>{
 const pin=await registerAssemblyClosedToolchain(),r=await observeClosedAssemblyRelocations(req(source,pin));
 assert.equal(r.status,'SYMBOLS_AND_RELOCATIONS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const o=r.observation;
 assert.deepEqual(o.symbols.map(x=>[x.kind,x.name,x.sizeBytes]),[['OBJECT','input_value',4],['FUNC','probe',10]]);
 assert.equal(o.relocations[0].target,'input_value');assert.equal(o.relocations[0].offset,2);
 assert.equal(source.slice(o.relocations[0].sourceRange.startByte,o.relocations[0].sourceRange.endByte),'input_value');
 assert.deepEqual(o.instructions.map(x=>x.sourceLine),[11,12,13]);assert.equal(o.instructions[0].registerWidthBits,32);
 assert.equal(o.data.value,7);assert.deepEqual(await observeClosedAssemblyRelocations(req(source,pin)),r);
});
test('native GNU assembler rejects incompatible operand register width and refuses external symbols and system calls',{skip:!enabled},async()=>{
 const pin=await registerAssemblyClosedToolchain(),r=await observeClosedAssemblyRelocations(req(source.replace('movl input_value(%rip), %eax','movl input_value(%rip), %rax'),pin));
 assert.equal(r.status,'ASSEMBLER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(x=>x.line===11));
 for(const s of [source.replace('movl input_value(%rip), %eax','movl foreign(%rip), %eax'),source.replace('  ret','  syscall'),source.replace('  ret','  call outside')]){
  assert.equal((await observeClosedAssemblyRelocations(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('actual assembly relocation and register width evidence advances only scoped assembly rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-assembly-native-relocations');
  assert.equal(Boolean(e),l.id==='assembly'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
