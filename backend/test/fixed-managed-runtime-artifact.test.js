import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedManagedArtifact,runFixedManagedArtifact} from '../src/fixed-managed-runtime-artifact.js';
import {inspectFixedManagedPe} from '../src/fixed-csharp-il-provenance.js';
test('actual Roslyn executable cannot masquerade as a library or native entry point',{skip:!process.env.TESTLAB_DOTNET_BIN},async t=>{
 const cwd=await mkdtemp(join(tmpdir(),'testlab-managed-entry-'));t.after(()=>rm(cwd,{recursive:true,force:true}));
 const tool=await registerFixedManagedArtifact('csharp'),r=await runFixedManagedArtifact({language:'csharp',source:'using System; public static class Fixture {public static void Main(){Console.WriteLine(7);}}',tool,cwd});
 assert.equal(r.output.trim(),'7');const artifact=await readFile(join(cwd,'Fixture.dll'));
 assert.throws(()=>inspectFixedManagedPe(artifact),/Unexpected CLR flags/);
 assert.equal(inspectFixedManagedPe(artifact,{managedEntryPoint:true}).artifactSha256,r.artifactSha256);
 const mutated=Buffer.from(artifact),pe=mutated.readUInt32LE(0x3c),opt=pe+24,sections=opt+mutated.readUInt16LE(pe+20),rva=mutated.readUInt32LE(opt+96+14*8);
 let cli;
 for(let i=0;i<mutated.readUInt16LE(pe+6);i++){const at=sections+i*40,start=mutated.readUInt32LE(at+12),size=mutated.readUInt32LE(at+16);if(rva>=start&&rva<start+size)cli=mutated.readUInt32LE(at+20)+rva-start;}
 assert.ok(Number.isInteger(cli));mutated.writeUInt32LE(mutated.readUInt32LE(cli+16)|0x10,cli+16);
 assert.throws(()=>inspectFixedManagedPe(mutated,{managedEntryPoint:true}),/Unexpected CLR flags/);
});
