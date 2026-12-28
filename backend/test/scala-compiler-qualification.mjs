import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdir, mkdtemp, readdir, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {delimiter, isAbsolute, join} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {analyzeSubmittedScala, scalaSampleObservation} from '../src/scala-bounded-syntax.js';

const version = '3.3.8';
const java = process.env.TESTLAB_SCALA_JAVA;
const distribution = process.env.TESTLAB_SCALA_DISTRIBUTION;
assert.ok(java && isAbsolute(java), 'Expected the job-provisioned Java executable');
assert.ok(distribution && isAbsolute(distribution), 'Expected the verified Scala distribution');

const lib = join(distribution, 'lib');
const libraries = await readdir(lib);
assert.ok(libraries.includes('scala3-compiler_3-' + version + '.jar'), 'Expected the pinned compiler JAR');
const runtimes = libraries.filter(file => /^scala(?:3-library_3|\-library)-[0-9.]+\.jar$/.test(file)).sort();
assert.equal(runtimes.length, 2, 'Expected Scala 2 and Scala 3 standard libraries from the distribution');
const compiler = ['-cp', join(lib, '*'), 'dotty.tools.dotc.Main'];
const runtime = runtimes.map(file => join(lib, file)).join(delimiter);
const compilerVersion = await runBoundedProcess({binary: java, args: [...compiler, '-version'], timeoutMs: 15000});
assert.equal(compilerVersion.status, 'COMMAND_SUCCEEDED', compilerVersion.output);
assert.equal(compilerVersion.outputTruncated, false);
assert.match(compilerVersion.output, /Scala compiler version 3\.3\.8\b/);

const library = {path: 'Library.scala', source: 'def inc(value: Int): Int = value + 1\n'};
const cases = [
  {
    id: 'submitted-call',
    files: [library, {path: 'Main.scala', source: 'def answer(ok: Boolean): Int = if ok then inc(41) else 0\n'}],
    syntax: ['PARSED', 'PARSED'], analysis: 'ANALYZED', compile: true,
  },
  {
    id: 'type-mismatch',
    files: [library, {path: 'Main.scala', source: 'def answer(): Int = inc(true)\n'}],
    syntax: ['PARSED', 'PARSED'], analysis: 'DIAGNOSTICS', compile: false, compilerError: 'Type Mismatch Error',
  },
  {
    id: 'unresolved-call',
    files: [{path: 'Main.scala', source: 'def answer(): Int = absent(41)\n'}],
    syntax: ['PARSED'], analysis: 'DIAGNOSTICS', compile: false, compilerError: 'Not Found Error',
  },
  {
    id: 'malformed-definition',
    files: [{path: 'Main.scala', source: 'def answer(): Int = if true then 42 else\n'}],
    syntax: ['SYNTAX_ERROR'], analysis: 'NOT_ANALYZED', compile: false, compilerError: 'Syntax Error',
  },
  {
    id: 'supported-by-compiler-outside-profile',
    files: [{path: 'Main.scala', source: 'package fixture\ndef answer[A](value: A): A = value\n'}],
    syntax: ['REJECTED'], analysis: 'NOT_ANALYZED', compile: true,
  },
];

const reports = [];
const root = await mkdtemp(join(tmpdir(), 'testlab-scala-compiler-'));
try {
  for (const fixture of cases) {
    const cwd = join(root, fixture.id);
    await mkdir(join(cwd, 'classes'), {recursive: true});
    for (const {path, source} of fixture.files) await writeFile(join(cwd, path), source);
    const syntax = fixture.files.map(({path, source}) => scalaSampleObservation(source, path).status);
    const analysis = analyzeSubmittedScala(fixture.files);
    assert.deepEqual(syntax, fixture.syntax, fixture.id);
    assert.equal(analysis.status, fixture.analysis, fixture.id);
    assert.equal(analysis.executed, false, fixture.id);

    const result = await runBoundedProcess({
      binary: java,
      args: [...compiler, '-color:never', '-classpath', runtime, '-d', 'classes', ...fixture.files.map(file => file.path)],
      cwd, timeoutMs: 45000, outputLimit: 16000,
    });
    assert.equal(result.terminationConfirmed, true, fixture.id);
    assert.equal(result.outputTruncated, false, fixture.id);
    if (fixture.compile) {
      assert.equal(result.status, 'COMMAND_SUCCEEDED', result.output);
      const outputFiles = await readdir(join(cwd, 'classes'), {recursive: true});
      assert.ok(outputFiles.some(file => file.endsWith('.class')), fixture.id);
    } else {
      assert.equal(result.status, 'COMMAND_FAILED', result.output);
      assert.match(result.output, /Main\.scala:\d+:\d+/, fixture.id);
      assert.ok(result.output.includes(fixture.compilerError), result.output);
    }
    reports.push({id: fixture.id, sources: analysis.sources, syntax, analysis: analysis.status,
      compiler: fixture.compile ? 'ACCEPTED' : 'REJECTED',
      compilerOutputSha256: createHash('sha256').update(result.output).digest('hex')});
  }
} finally {
  await rm(root, {recursive: true, force: true});
}
console.log(JSON.stringify({compilerVersion: version, executedFixtureCode: false, cases: reports}));
