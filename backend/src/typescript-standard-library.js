import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, join} from 'node:path';
import {PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

// Exact transitive ES2022 declaration closure from TypeScript 6.0.3.
// This is a toolchain input, never an arbitrary submitted filesystem path.
const names=Object.freeze([
  "lib.decorators.d.ts",
  "lib.decorators.legacy.d.ts",
  "lib.es2015.collection.d.ts",
  "lib.es2015.core.d.ts",
  "lib.es2015.d.ts",
  "lib.es2015.generator.d.ts",
  "lib.es2015.iterable.d.ts",
  "lib.es2015.promise.d.ts",
  "lib.es2015.proxy.d.ts",
  "lib.es2015.reflect.d.ts",
  "lib.es2015.symbol.d.ts",
  "lib.es2015.symbol.wellknown.d.ts",
  "lib.es2016.array.include.d.ts",
  "lib.es2016.d.ts",
  "lib.es2016.intl.d.ts",
  "lib.es2017.arraybuffer.d.ts",
  "lib.es2017.d.ts",
  "lib.es2017.date.d.ts",
  "lib.es2017.intl.d.ts",
  "lib.es2017.object.d.ts",
  "lib.es2017.sharedmemory.d.ts",
  "lib.es2017.string.d.ts",
  "lib.es2017.typedarrays.d.ts",
  "lib.es2018.asyncgenerator.d.ts",
  "lib.es2018.asynciterable.d.ts",
  "lib.es2018.d.ts",
  "lib.es2018.intl.d.ts",
  "lib.es2018.promise.d.ts",
  "lib.es2018.regexp.d.ts",
  "lib.es2019.array.d.ts",
  "lib.es2019.d.ts",
  "lib.es2019.intl.d.ts",
  "lib.es2019.object.d.ts",
  "lib.es2019.string.d.ts",
  "lib.es2019.symbol.d.ts",
  "lib.es2020.bigint.d.ts",
  "lib.es2020.d.ts",
  "lib.es2020.date.d.ts",
  "lib.es2020.intl.d.ts",
  "lib.es2020.number.d.ts",
  "lib.es2020.promise.d.ts",
  "lib.es2020.sharedmemory.d.ts",
  "lib.es2020.string.d.ts",
  "lib.es2020.symbol.wellknown.d.ts",
  "lib.es2021.d.ts",
  "lib.es2021.intl.d.ts",
  "lib.es2021.promise.d.ts",
  "lib.es2021.string.d.ts",
  "lib.es2021.weakref.d.ts",
  "lib.es2022.array.d.ts",
  "lib.es2022.d.ts",
  "lib.es2022.error.d.ts",
  "lib.es2022.intl.d.ts",
  "lib.es2022.object.d.ts",
  "lib.es2022.regexp.d.ts",
  "lib.es2022.string.d.ts",
  "lib.es5.d.ts"
]);
export const standardLibraryManifestSha256='37b906546a6860684dcdf829089f68072a548749e31b4df80f3f342740ce2bf6';
export const standardLibraryPrefix='/__testlab_pinned_es2022__/';
const hash=value=>createHash('sha256').update(value).digest('hex');

export function loadPinnedStandardLibrary(){
 const require=createRequire(import.meta.url);
 const root=dirname(require.resolve('typescript'));
 const sources=new Map(),manifest=[];
 for(const name of names){
  const bytes=readFileSync(join(root,name));
  manifest.push([name,hash(bytes)]);
  sources.set(standardLibraryPrefix+name,bytes.toString('utf8'));
 }
 if(hash(JSON.stringify(manifest))!==standardLibraryManifestSha256)throw Error('Unpinned TypeScript ES2022 standard library');
 return {sources,scope:{target:'ES2022',compilerVersion:PINNED_TYPESCRIPT_VERSION,
  manifestSha256:standardLibraryManifestSha256,files:names.length}};
}
