import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {inventoryFrameworkManifests,frameworkManifestLanguageIds} from '../src/framework-manifest-inventory.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),rev='a'.repeat(64),f=(path,source)=>({path,source,sourceSha256:hash(source)}),run=files=>inventoryFrameworkManifests({revisionSha256:rev,files});
test('actual bounded declared manifests identify framework candidates across native ecosystem formats',()=>{
 const files=[
  f('web/package.json','{"dependencies":{"react":"^19.0.0","express":"5.1.0"},"devDependencies":{"vitest":"3.0.0"}}'),
  f('flutter/pubspec.yaml','name: fixture\ndependencies:\n  flutter:\n    sdk: flutter\n  dio: ^5.0.0\n'),
  f('python/requirements.txt','FastAPI==0.115.0\npytest==8.3.0\n'),
  f('go/go.mod','module example.invalid/project\ngo 1.27.5\nrequire (\n github.com/gin-gonic/gin v1.10.0\n github.com/stretchr/testify v1.9.0 // indirect\n)\n'),
  f('rust/Cargo.toml','[package]\nname = "fixture"\n[dependencies]\naxum = "0.8"\ntokio = "1.0"\n'),
  f('php/composer.json','{"require":{"laravel/framework":"^12.0"},"require-dev":{"phpunit/phpunit":"^11.0"}}'),
  f('ruby/Gemfile','source "https://rubygems.org"\ngem "rails", "~> 7.1"\n'),
  f('julia/Project.toml','[deps]\nDataFrames = "a93c6f00-e57d-5684-b7b6-d8193f3e46c0"\n[compat]\nDataFrames = "1.7"\n'),
  f('r/DESCRIPTION','Package: fixture\nImports: shiny (>= 1.8),\n ggplot2\n'),
  f('dotnet/fixture.csproj','<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="9.0.0"/></ItemGroup></Project>'),
  f('jvm/pom.xml','<project><modelVersion>4.0.0</modelVersion><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.5.0</version></dependency></dependencies></project>')
 ];
 const r=run(files);assert.equal(r.status,'DECLARED_FRAMEWORK_CANDIDATES',JSON.stringify(r));assert.equal(r.manifests.length,11);assert.equal(frameworkManifestLanguageIds.length,14);
 assert.deepEqual(r.manifests.flatMap(m=>m.known.map(k=>k.framework)).sort(),['React','Express','Vitest','Flutter','Dio','FastAPI','pytest','Gin','Testify','Axum','Tokio','Laravel','PHPUnit','Rails','DataFrames.jl','Shiny','ggplot2','Entity Framework Core','Spring Boot'].sort());
 for(const m of r.manifests){const source=Buffer.from(files.find(f=>f.path===m.path).source);for(const k of m.known){assert.ok(k.endByte>k.startByte&&k.endByte<=source.length);assert.ok(source.subarray(k.startByte,k.endByte).toString().length>0);}}
 assert.deepEqual(run([...files].reverse()),r);assert.equal(r.executed,false);assert.equal(r.dependencyResolution,'NOT_PERFORMED');assert.equal(r.frameworkRuntimeVerified,false);
});
test('malformed identity, shadowed declarations, alias and conditional manifest constructs fail closed or stay explicit partial',()=>{
 for(const files of [
  [f('../package.json','{}')],[f('package.json','{"dependencies":{"react":"1","react":"2"}}')],[f('pubspec.yaml','dependencies:\n  flutter: {sdk: flutter}\n  flutter: {sdk: flutter}\n')],
  [f('jvm/pom.xml','<!DOCTYPE project SYSTEM "external"><project/>')],[f('jvm/pom.xml','<project/><project/>')],[f('jvm/pom.xml','<project><dependencies></project>')],[f('Project.toml','[deps]\nFlux = "a93c6f00-e57d-5684-b7b6-d8193f3e46c0"\nFlux = "a93c6f00-e57d-5684-b7b6-d8193f3e46c0"\n')],
  [f('package.json','{}'),f('package.json','{}')],[{...f('package.json','{}'),sourceSha256:'b'.repeat(64)}]
 ])assert.equal(run(files).status,'BLOCKED',JSON.stringify(files));
 for(const file of [
  f('package.json','{"dependencies":{"react":"file:../secret"}}'), f('requirements.txt','-r remote.txt\nfastapi==0.115.0\n'),
  f('go.mod','module a\nreplace github.com/gin-gonic/gin => ../external\n'), f('Gemfile','if ENV["DYNAMIC"]\ngem "rails", "7.1"\nend'),
  f('fixture.csproj','<Project><ItemGroup Condition="unresolved"><PackageReference Include="NUnit" Version="4.0.0"/></ItemGroup></Project>'),
  f('Cargo.toml','[dependencies]\ntokio = { version = "1", features = ["full"] }\n')
 ]){const r=run([file]);assert.equal(r.status,'PARTIAL_DECLARED_FRAMEWORKS',JSON.stringify(r));assert.equal(r.packagesInstalled,false);assert.ok(r.manifests[0].unresolved.length);}
 assert.equal(run([f('notes.txt','react')]).status,'NO_DECLARED_MANIFESTS');
});
test('native TypeScript AST binds direct framework imports only to nearest declared project context',()=>{
 const files=[f('package.json','{"dependencies":{"react":"19.0.0"}}'),f('apps/site/package.json','{"dependencies":{"next":"15.0.0"}}'),
  f('src/App.tsx','import React from "react";\n// import "express";\nconst literal="import fastify";'),
  f('apps/site/app.ts','import {redirect} from "next/navigation";\nexport {x} from "react";\nvoid import("fastify");'),
  f('apps/site/broken.ts','import { from "next";')];
 const r=run(files);assert.equal(r.status,'PARTIAL_DECLARED_FRAMEWORKS');
 const app=r.sourceReferences.find(x=>x.path==='src/App.tsx');assert.equal(app.status,'STATIC_REFERENCES_OBSERVED');assert.equal(app.references.length,1);assert.equal(app.references[0].declarationStatus,'DECLARED_CANDIDATE');
 const inner=r.sourceReferences.find(x=>x.path==='apps/site/app.ts');assert.equal(inner.dynamicUnresolved,1);assert.deepEqual(inner.references.map(x=>[x.packageId,x.manifestPath,x.declarationStatus]),[['next','apps/site/package.json','DECLARED_CANDIDATE'],['react','apps/site/package.json','UNDECLARED_FRAMEWORK_REFERENCE']]);
 assert.equal(r.sourceReferences.find(x=>x.path==='apps/site/broken.ts').status,'SOURCE_NOT_ANALYZED');
 assert.equal(Buffer.from(files[2].source).subarray(app.references[0].startByte,app.references[0].endByte).toString(),'"react"');assert.equal(r.frameworkRuntimeVerified,false);
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('framework declaration evidence is scoped only to registered manifest ecosystems and criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-framework-manifest-inventory');assert.equal(Boolean(e),frameworkManifestLanguageIds.includes(l.id)&&['LANG-01','LANG-12'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
