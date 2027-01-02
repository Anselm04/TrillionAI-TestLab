import {fixedGoCrossImageSource} from './fixed-go-cross-image.js';
import {fixedCrossPlatformObjectSource} from './fixed-cross-platform-object.js';
import {independentStaticCorpusIds,independentStaticCorpusSource} from './independent-static-corpus.js';
// Fixed repository-owned fixtures only. No caller-supplied source, path, or command.
const single=(adapterId,module,register,observe,path,source,expectedStatus,rejection)=>({adapterId,module,register,observe,fixture:{path,source},expectedStatus,rejection});
const web=Object.freeze({adapterId:'submitted-web-static-semantic-bindings',module:'web-closed-semantic-bindings',
 register:'registerWebSemanticToolchain',observe:'observeClosedWebSemantics',
 fixture:{html:"<!doctype html><html><head><title>Demo</title></head><body><main id=\"panel\"><label for=\"field\">Name</label><input id=\"field\" type=\"text\"><button id=\"save\" class=\"primary\" type=\"button\" tabindex=\"0\" aria-labelledby=\"caption\"><span id=\"caption\">Save</span></button></main></body></html>",css:"main > button.primary { width: 120px; color: #fff; } #save { opacity: 1; } input { display: block; }"},expectedStatus:'BINDINGS_AND_TYPED_VALUES_OBSERVED',rejection:'SEMANTIC_DIAGNOSTICS'});
const entries={
  "assembly": single("submitted-assembly-native-relocations", "assembly-closed-relocations", 'registerAssemblyClosedToolchain', 'observeClosedAssemblyRelocations', "fixture.s", ".data\n.globl input_value\n.type input_value, @object\n.size input_value, 4\ninput_value:\n  .long 7\n.text\n.globl probe\n.type probe, @function\nprobe:\n  movl input_value(%rip), %eax\n  addl $3, %eax\n  ret\n.size probe, .-probe\n.section .note.GNU-stack,\"\",@progbits\n", "SYMBOLS_AND_RELOCATIONS_OBSERVED", "ASSEMBLER_REJECTED"),
  "clojure": single("submitted-clojure-native-analyzer", "clojure-closed-analyzer", 'registerClojureClosedToolchain', 'observeClosedClojureAnalyzer', "fixture.clj", "(fn [^long a ^long b]\n  (let [a (+ a b)\n        total (+ a b)]\n    (+ total a)))\n", "TYPED_BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "elixir": single("submitted-elixir-native-compiler", "elixir-closed-compiler", 'registerElixirClosedToolchain', 'observeClosedElixirCompiler', "fixture.ex", "defmodule Fixture do\n  @spec add(integer(), integer()) :: integer()\n  def add(a, b), do: a + b\n  @spec probe(integer(), integer()) :: integer()\n  def probe(a, b) do\n    total = add(a, b)\n    total + 1\n  end\n  @spec integerprobe() :: integer()\n  def integerprobe(), do: 7\n  @spec floatprobe() :: float()\n  def floatprobe(), do: 2.5\n  @spec boolprobe() :: boolean()\n  def boolprobe(), do: true\nend\n", "BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "erlang": single("submitted-erlang-native-core", "erlang-closed-compiler", 'registerErlangClosedToolchain', 'observeClosedErlangCompiler', "fixture.erl", "-module(fixture).\n-export([add/2, probe/2, integerprobe/0, floatprobe/0, boolprobe/0]).\n-spec add(integer(), integer()) -> integer().\nadd(A, B) -> A + B.\n-spec probe(integer(), integer()) -> integer().\nprobe(A, B) -> Total = add(A, B), Total + 1.\n-spec integerprobe() -> integer().\nintegerprobe() -> 7.\n-spec floatprobe() -> float().\nfloatprobe() -> 2.5.\n-spec boolprobe() -> boolean().\nboolprobe() -> true.\n", "BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "haskell": single("submitted-haskell-native-renamer", "haskell-closed-renamer", 'registerHaskellClosedToolchain', 'observeClosedHaskellRenamer', "Fixture.hs", "module Fixture where\nadd :: Int -> Int -> Int\nadd a b = a + b\nprobe :: Int -> Int -> Int\nprobe a b = let total = add a b in total + 1\n", "TYPED_BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "julia": single("submitted-julia-native-typed-ir", "julia-closed-ir", 'registerJuliaClosedToolchain', 'observeClosedJuliaIr', "fixture.jl", "function add(a::Int, b::Int)\n    a + b\nend\nfunction probe(a::Int, b::Int)\n    total = add(a, b)\n    total + 1\nend\n", "TYPED_BINDINGS_OBSERVED", "UNRESOLVED_GLOBAL_OBSERVED"),
  "objective-c": single("submitted-objective-c-native-ast", "objective-c-closed-ast", 'registerObjectiveCClosedToolchain', 'observeClosedObjectiveCAst', "fixture.m", "__attribute__((objc_root_class))\n@interface Fixture\n+ (int)add:(int)a with:(int)b;\n@end\n@implementation Fixture\n+ (int)add:(int)a with:(int)b { return a + b; }\n@end\nint probe(int a, int b) { return [Fixture add:a with:b]; }\n", "TYPED_BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "ocaml": single("submitted-ocaml-native-typedtree", "ocaml-closed-typedtree", 'registerOcamlClosedToolchain', 'observeClosedOcamlTypedtree', "fixture.ml", "let add (a : int) (b : int) = a + b\nlet probe (a : int) (b : int) =\n  let total = add a b in\n  total + 1\n", "TYPED_BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "powershell": single("submitted-powershell-native-analysis", "powershell-closed-analysis", 'registerPowerShellClosedToolchain', 'observeClosedPowerShellAnalysis', "fixture.ps1", "function Add-Value {\n    param([int]$a, [int]$b)\n    return $a + $b\n}\nfunction Get-Value {\n    param([int]$a, [int]$b)\n    [int]$total = Add-Value $a $b\n    return $total + 1\n}\n", "TYPED_BINDINGS_OBSERVED", "UNRESOLVED_VARIABLE_OBSERVED"),
  "r": single("submitted-r-native-bytecode", "r-closed-bytecode", 'registerRClosedToolchain', 'observeClosedRBytecode', "fixture.R", "add <- function(a, b) {\n  a + b\n}\nprobe <- function(a, b) {\n  total <- add(a, b)\n  total + 1\n}\nintegerprobe <- function(a) {\n  7L\n}\nrealprobe <- function(a) {\n  2.5\n}\nlogicalprobe <- function(a) {\n  TRUE\n}\ntextprobe <- function(a) {\n  \"abc\"\n}\n", "BINDINGS_OBSERVED", "UNBOUND_VARIABLE_OBSERVED"),
  "swift": single("submitted-swift-native-ast", "swift-closed-ast", 'registerSwiftClosedToolchain', 'observeClosedSwiftAst', "fixture.swift", "func add(_ a: Int, _ b: Int) -> Int {\n    return a + b\n}\nfunc probe(_ a: Int, _ b: Int) -> Int {\n    let total = add(a, b)\n    return total + 1\n}\n", "TYPED_BINDINGS_OBSERVED", "COMPILER_REJECTED"),
  "webassembly": single("submitted-wasm-native-control-flow", "wasm-closed-control-flow", 'registerWasmControlFlow', 'observeClosedWasmControlFlow', "fixture.wat", "(module\n  (func (export \"probe\") (param i32) (result i32)\n    block\n      loop\n        local.get 0\n        i32.eqz\n        br_if 1\n        local.get 0\n        i32.const 1\n        i32.sub\n        local.set 0\n        br 0\n      end\n    end\n    local.get 0\n    if (result i32)\n      i32.const 1\n    else\n      i32.const 0\n    end\n  ))\n", "CONTROL_FLOW_OBSERVED", "NATIVE_VALIDATION_REJECTED"),
  "ada": single("submitted-ada-native-gnat-xref", "ada-closed-xref", 'registerAdaClosedToolchain', 'observeClosedAdaXref', "fixture.adb", "procedure Fixture is\n   function Twice (X : Integer) return Integer is\n      Local : Integer := X + X;\n   begin\n      return Local;\n   end Twice;\n   function Run (X : Integer) return Integer is\n      Local : Integer := Twice (X);\n   begin\n      return Local;\n   end Run;\n   function Widen (X : Long_Integer) return Long_Integer is\n   begin\n      return X + 1;\n   end Widen;\n   Value : Integer := Run (3);\nbegin\n   null;\nend Fixture;\n", "XREF_OBSERVED", 'COMPILER_REJECTED'),
  "fortran": single("submitted-fortran-native-symbols", "fortran-closed-symbols", 'registerFortranClosedToolchain', 'observeClosedFortranSymbols', "fixture.f90", "module fixture\nimplicit none\ncontains\ninteger function twice(x) result(y)\ninteger, intent(in) :: x\ninteger :: local\nlocal = x+x\ny = local\nend function twice\ninteger function run(x) result(y)\ninteger, intent(in) :: x\ninteger :: local\nlocal=twice(x)\ny=local\nend function run\nreal function scale(x) result(y)\nreal, intent(in) :: x\ny=x+x\nend function scale\nend module fixture\n", "SYMBOLS_OBSERVED", 'COMPILER_REJECTED'),
  "cobol": single("submitted-cobol-native-symbols", "cobol-native-symbols", 'registerCobolClosedToolchain', 'observeClosedCobolSymbols', "fixture.cob", "identification division.\nprogram-id. fixture.\ndata division.\nworking-storage section.\n01 input-value pic 9(4).\n01 total-value pic 9(6).\n01 flag-value pic x(1).\n01 unused-value pic 9(2).\nprocedure division.\nmain-section.\n    move 7 to input-value\n    compute total-value = input-value + 1\n    move 'Y' to flag-value\n    stop run.\n", "SYMBOLS_OBSERVED", 'COMPILER_REJECTED'),
  "vhdl": single("submitted-vhdl-ghdl-semantics", "vhdl-closed-semantics", 'registerVhdlClosedToolchain', 'observeClosedVhdlSemantics', "fixture.vhd", "entity fixture is\n port(a,b: in integer; y: out integer);\nend entity;\narchitecture rtl of fixture is\n function add(x,z: integer) return integer is\n begin\n  return x+z;\n end function;\nbegin\n y <= add(a,b);\nend architecture;\n", "SEMANTICS_OBSERVED", 'COMPILER_REJECTED'),
  "terraform": single("submitted-terraform-provider-free-dependencies", "terraform-closed-dependencies", 'registerTerraformClosedToolchain', 'observeClosedTerraformDependencies', "main.tf", "variable \"seed\" {\n  type = number\n  default = 4\n}\nlocals {\n  base = var.seed + 2\n  total = local.base + 3\n}\noutput \"result\" {\n  value = local.total\n}\n", "DEPENDENCIES_OBSERVED", 'COMPILER_REJECTED'),
  verilog: {...single('submitted-hdl-native-netlist','hdl-closed-netlist','registerHdlClosedToolchain','observeClosedHdlNetlist',"fixture.v","module fixture(input wire signed [7:0] a, input wire signed [7:0] b, output wire signed [7:0] y);\nwire signed [7:0] total;\nassign total = a + b;\nassign y = total;\nendmodule\n",'NETLIST_OBSERVED','COMPILER_REJECTED'),nativeLanguage:'verilog'},
  systemverilog: {...single('submitted-hdl-native-netlist','hdl-closed-netlist','registerHdlClosedToolchain','observeClosedHdlNetlist',"fixture.sv","module fixture(input logic signed [7:0] a, input logic signed [7:0] b, output logic signed [7:0] y);\nlogic signed [7:0] total;\nassign total = a + b;\nassign y = total;\nendmodule\n",'NETLIST_OBSERVED','COMPILER_REJECTED'),nativeLanguage:'systemverilog'},
  zig: single('submitted-zig-native-closed-ir','zig-closed-ir','registerZigClosedToolchain','observeClosedZigIr','fixture.zig',"noinline fn twice(x: i32) i32 { return x + x; }\nexport fn run(x: i32) i32 { const local: i32 = twice(x); return local; }\nexport fn widen(x: i64) i64 { return x + 1; }\n",'IR_OBSERVED','COMPILER_REJECTED'),
  rust:{adapterId:'submitted-rust-closed-ownership',module:'rust-closed-ownership',register:'registerRustOwnershipToolchain',observe:'observeClosedRustOwnership',fixture:{source:"struct Token { value: i32 }\npub fn probe() -> i32 { let mut first = Token { value: 7 }; let shared = &first; let n = shared.value; let exclusive = &mut first; exclusive.value = n + 1; first.value }\n"},expectedStatus:'COMPILER_ACCEPTED',rejection:['OWNERSHIP_REJECTED','COMPILER_REJECTED']},
  csharp: {adapterId:'submitted-csharp-roslyn-closed-semantic',module:'csharp-closed-semantics',register:'registerCSharpSemanticToolchain',observe:'observeClosedCSharpSemantics',fixture:{files:[
 {path:'src/Math.cs',source:'namespace Calc; public static class Math { public static int Twice(int x) { return x + x; } public static long Twice(long x) { return x + x; } public static long Widen(long x) { return x; } }'},
 {path:'src/Runner.cs',source:'namespace Calc; public static class Runner { public static long Run(long x) { var local = Math.Twice(x); return local; } public static int Small(int x) { var local = Math.Twice(x); return local; } public static long Convert(int n) { return Math.Widen(n); } }'}
]},expectedStatus:'SEMANTICS_OBSERVED',rejection:'COMPILER_REJECTED'},
  dart: {adapterId:'submitted-dart-native-closed-semantics',module:'dart-closed-semantics',register:'registerDartSemanticToolchain',observe:'observeClosedDartSemantics',fixture:{files:[
 {path:'lib/math.dart',source:'int twice(int x) => x + x;\ndouble widen(double x) => x + 0.5;\n'},
 {path:'main.dart',source:"import 'lib/math.dart';\nint run(int x) {\n  var result = twice(x);\n  return result;\n}\ndouble decimal(double x) {\n  var result = widen(x);\n  return result;\n}\n"}
]},expectedStatus:'SEMANTICS_OBSERVED',rejection:'COMPILER_REJECTED'},
  java: {adapterId:'submitted-java-native-closed-semantics',module:'java-closed-semantics',register:'registerJavaClosedToolchain',observe:'observeClosedJavaSemantics',fixture:{files:[
 {path:'src/demo/Util.java',source:'package demo; public final class Util { static int twice(int x){return x+x;} static long twice(long x){return x+x;} static long widen(long x){return x;} }'},
 {path:'src/demo/Runner.java',source:'package demo; public final class Runner { static long run(long x){var local=Util.twice(x);return local;} static int small(int x){var local=Util.twice(x);return local;} static long convert(int x){return Util.widen(x);} }'},
]},expectedStatus:'SEMANTICS_OBSERVED',rejection:'COMPILER_REJECTED'},
  kotlin: {adapterId:'submitted-kotlin-native-ir-semantics',module:'kotlin-closed-ir',register:'registerKotlinClosedToolchain',observe:'observeClosedKotlinIr',fixture:{files:[
 {path:'src/Util.kt',source:'package fixture\nfun choose(v: Int): Int = v + 1\nfun choose(v: Long): Long = v + 2L\nfun keep(v: Int?): Int? = v\n'},
 {path:'src/Runner.kt',source:'package fixture\nfun run(v: Int): Int { val local = choose(v); return local }\nfun runLong(v: Long): Long { val local = choose(v); return local }\n'},
]},expectedStatus:'IR_OBSERVED',rejection:'COMPILER_REJECTED'},
  fsharp: {adapterId:'submitted-fsharp-native-closed-semantics',module:'fsharp-closed-semantics',register:'registerFSharpClosedToolchain',observe:'observeClosedFSharpSemantics',fixture:{files:[
 {path:'src/Util.fs',source:'module Fixture.Util\nlet twice (x:int) = x + x\nlet twiceLong (x:int64) = x + x\n'},
 {path:'src/Runner.fs',source:'module Fixture.Runner\nlet run (x:int) =\n    let local = Fixture.Util.twice x\n    local\nlet runLong (x:int64) =\n    let local = Fixture.Util.twiceLong x\n    local\n'},
]},expectedStatus:'SEMANTICS_OBSERVED',rejection:'COMPILER_REJECTED'},
  php: {...single('submitted-dynamic-native-static','dynamic-native-static','registerDynamicNativeStaticToolchain','observeDynamicNativeStatic',"fixture.php","<?php\nfunction twice(int $a): int { $sum = $a + 2; return $sum; }\nfunction probe(float $a): float { return $a + 0.5; }\n",'STATIC_NATIVE_OBSERVED','NATIVE_REJECTED'),nativeLanguage:'php',registerLanguage:true},
  ruby: {...single('submitted-dynamic-native-static','dynamic-native-static','registerDynamicNativeStaticToolchain','observeDynamicNativeStatic',"fixture.rb","def fixture(a)\n  whole = 7\n  decimal = 2.5\n  word = \"abc\"\n  flag = true\n  total = whole + a\n  total\nend\n",'STATIC_NATIVE_OBSERVED','NATIVE_REJECTED'),nativeLanguage:'ruby',registerLanguage:true},
  lua: {...single('submitted-dynamic-native-static','dynamic-native-static','registerDynamicNativeStaticToolchain','observeDynamicNativeStatic',"fixture.lua","local a = 7\nlocal b = 2.5\nlocal c = \"abc\"\nlocal d = true\nlocal e = a + 1\nreturn e\n",'STATIC_NATIVE_OBSERVED','NATIVE_REJECTED'),nativeLanguage:'lua',registerLanguage:true},
  matlab: {...single('submitted-dynamic-native-static','dynamic-native-static','registerDynamicNativeStaticToolchain','observeDynamicNativeStatic',"fixture.m","function y = fixture(a,b)\n  total = a + b;\n  y = total + 1;\nendfunction\n",'STATIC_NATIVE_OBSERVED','NATIVE_REJECTED'),nativeLanguage:'matlab',registerLanguage:true},
  shell: single('submitted-shell-native-static-types','shell-closed-static-types','registerShellStaticTypeToolchain','observeShellClosedStaticTypes','fixture.sh',"#!/bin/bash\ndeclare -a items=(one two)\ndeclare -i count=3\ndeclare scalar=hello\nprintf '%s\\n' \"${items[0]}\" \"$count\" \"$scalar\"\n",'STATIC_TYPES_OBSERVED','STATIC_TYPE_DIAGNOSTICS'),
  dockerfile: single('submitted-dockerfile-static-types','dockerfile-static-types','registerDockerfileStaticTypeToolchain','observeDockerfileStaticTypes','Dockerfile',"FROM scratch\nARG PORT=8080\nENV MODE=production\nEXPOSE 8080/tcp 53/udp\nUSER 1001:1002\nWORKDIR /app\nVOLUME [\"/data\", \"/vol\"]\nSTOPSIGNAL SIGTERM\n",'STATIC_TYPES_OBSERVED','STATIC_TYPE_DIAGNOSTICS'),
  html:web,css:web,
};
for(const languageId of independentStaticCorpusIds){
 const f=independentStaticCorpusSource(languageId);
 entries[languageId]={...single('registered-independent-static-corpus','independent-static-corpus','registerIndependentStaticCorpus','observeIndependentStaticCorpus',f.path,f.source,'STATIC_CORPUS_MATCHED','STATIC_CORPUS_REJECTED'),nativeLanguage:languageId,registerLanguage:true};
}
export const fixedSemanticFixtureIds=Object.freeze(Object.keys(entries).sort());
export function fixedSemanticFixture(languageId){
 if(typeof languageId!=='string'||!Object.hasOwn(entries,languageId))throw Error('Unknown fixed semantic fixture');
 return structuredClone(entries[languageId]);
}

// The negative controls are separate immutable native fixtures. They are
// enrolled independently from the positive adapter and never execute the
// submitted source. Expected diagnostics come from the existing actual
// compiler regression controls, not language heuristics.
const negative={
 clojure:{path:'fixture.clj',source:entries.clojure.fixture.source.replace('(+ total a)','(+ total missing)'),status:'COMPILER_REJECTED',criterion:'LANG-06'},
 css:{html:web.fixture.html,css:web.fixture.css.replace('120px','red'),status:'SEMANTIC_DIAGNOSTICS',diagnostic:'invalid-css-property-value'},
 html:{html:web.fixture.html.replace('for="field"','for="missing"').replace('tabindex="0"','tabindex="bad"'),css:web.fixture.css,status:'SEMANTIC_DIAGNOSTICS',diagnostic:'unresolved-idref',criterion:'LANG-06'},
 dockerfile:{path:'Dockerfile',source:entries.dockerfile.fixture.source.replace('8080/tcp','65536/tcp').replace('1001:1002','abc:1002').replace('/app','relative').replace('"/data"','"../data"').replace('SIGTERM','99'),status:'STATIC_TYPE_DIAGNOSTICS'},
 julia:{path:'fixture.jl',source:entries.julia.fixture.source.replace('total + 1','unknownvalue + 1'),status:'UNRESOLVED_GLOBAL_OBSERVED',criterion:'LANG-06',controlKind:'UNRESOLVED'},
 'objective-c':{path:'fixture.m',source:entries['objective-c'].fixture.source.replace('a + b','@"bad"'),status:'COMPILER_REJECTED'},
 powershell:{path:'fixture.ps1',source:entries.powershell.fixture.source.replace('$total + 1','$missing + 1'),status:'UNRESOLVED_VARIABLE_OBSERVED',criterion:'LANG-06',controlKind:'UNRESOLVED'},
 r:{path:'fixture.R',source:entries.r.fixture.source.replace('total + 1','unknownvalue + 1'),status:'UNBOUND_VARIABLE_OBSERVED',criterion:'LANG-06',controlKind:'UNRESOLVED'},
 shell:{path:'fixture.sh',source:"#!/bin/bash\ndeclare -a items=(one two)\nitems=hello\nprintf '%s\\n' \"$items\" \"$missing\"\n",status:'STATIC_TYPE_DIAGNOSTICS'},
 terraform:{path:'main.tf',source:entries.terraform.fixture.source.replace('default = 4','default = "bad"'),status:'COMPILER_REJECTED'},
 verilog:{path:'fixture.v',source:entries.verilog.fixture.source.replaceAll('total','module'),status:'COMPILER_REJECTED',criterion:'LANG-02'},
 webassembly:{path:'fixture.wat',source:entries.webassembly.fixture.source.replace('br 0','br 9'),status:'NATIVE_VALIDATION_REJECTED',criterion:'LANG-07'},
 php:{path:'fixture.php',source:'<?php\nfunction probe(int $a): void { return $a + 1; }\n',status:'NATIVE_REJECTED'},
 ruby:{path:'fixture.rb',source:'def fixture(a)\n  whole = 7 8\n  total = whole + a\n  total\nend\n',status:'NATIVE_REJECTED',criterion:'LANG-02'},
 lua:{path:'fixture.lua',source:'local a = \nreturn a\n',status:'NATIVE_REJECTED',criterion:'LANG-02'},
 matlab:{path:'fixture.m',source:'function y = fixture(a,b)\n  total = ;\n  y = total + 1;\nendfunction\n',status:'NATIVE_REJECTED',criterion:'LANG-02'},
 ada:{path:'fixture.adb',source:entries.ada.fixture.source.replace('function Run (X : Integer)','function Run (X : Long_Integer)'),status:'COMPILER_REJECTED'},
 fortran:{path:'fixture.f90',source:entries.fortran.fixture.source.replace('integer function run(x) result(y)\ninteger, intent(in) :: x','integer function run(x) result(y)\nreal, intent(in) :: x'),status:'COMPILER_REJECTED'},
 cobol:{path:'fixture.cob',source:entries.cobol.fixture.source.replace('compute total-value','compute flag-value'),status:'COMPILER_REJECTED'},
 assembly:{path:'fixture.s',source:entries.assembly.fixture.source.replace('movl input_value(%rip), %eax','movl input_value(%rip), %rax'),status:'ASSEMBLER_REJECTED'},
 ocaml:{path:'fixture.ml',source:entries.ocaml.fixture.source.replace('a + b','a + "bad"'),status:'COMPILER_REJECTED'},
 haskell:{path:'Fixture.hs',source:entries.haskell.fixture.source.replace('a + b','a + "bad"'),status:'COMPILER_REJECTED'},
 elixir:{path:'fixture.ex',source:entries.elixir.fixture.source.replace('total + 1','missing + 1'),status:'COMPILER_REJECTED',criterion:'LANG-06'},
 erlang:{path:'fixture.erl',source:entries.erlang.fixture.source.replace('Total + 1','Missing + 1'),status:'COMPILER_REJECTED',criterion:'LANG-06'},
 systemverilog:{path:'fixture.sv',source:entries.systemverilog.fixture.source.replace('assign y = total;','assign y = total;\nassign y = b;'),status:'COMPILER_REJECTED',criterion:'LANG-06'},
 vhdl:{path:'fixture.vhd',source:entries.vhdl.fixture.source.replace('port(a,b: in integer;','port(a: in boolean; b: in integer;'),status:'COMPILER_REJECTED'},
 csharp:{files:[entries.csharp.fixture.files[0],{path:'src/Runner.cs',source:'namespace Calc; public static class Runner { public static int Run() { return Math.Twice(true); } }'}],status:'COMPILER_REJECTED',diagnostic:'CS1503'},
 dart:{files:[entries.dart.fixture.files[0],{path:'main.dart',source:"import 'lib/math.dart';\nint run() => twice(true);\n"}],status:'COMPILER_REJECTED',diagnostic:'ARGUMENT_TYPE_NOT_ASSIGNABLE'},
 java:{files:[entries.java.fixture.files[0],{path:'src/demo/Runner.java',source:'package demo; public class Runner { static int run(){return Util.twice(true);} }'}],status:'COMPILER_REJECTED'},
 kotlin:{files:[{path:'src/Bad.kt',source:'package fixture\nfun bad(v: Int?): Int = v\n'}],status:'COMPILER_REJECTED',diagnostic:'TYPE_MISMATCH'},
 fsharp:{files:[entries.fsharp.fixture.files[0],{path:'src/Runner.fs',source:'module Fixture.Runner\nlet run () = Fixture.Util.twice true\n'}],status:'COMPILER_REJECTED',diagnostic:'FS'},
 rust:{source:'struct Token { value: i32 }\npub fn probe() -> i32 { let first = Token { value: 7 }; let second = first; first.value + second.value }',status:'OWNERSHIP_REJECTED',diagnostic:'E0382'},
 swift:{path:'fixture.swift',source:entries.swift.fixture.source.replace('a + b','a + "bad"'),status:'COMPILER_REJECTED'},
 zig:{path:'fixture.zig',source:'export fn bad(x: i64) i32 { return x; }',status:'COMPILER_REJECTED'},
};
export const fixedNegativeSemanticFixtureIds=Object.freeze(Object.keys(negative).sort());
export function fixedNegativeSemanticFixture(languageId){
 if(!Object.hasOwn(negative,languageId))throw Error('Unknown fixed negative semantic fixture');
 const base=fixedSemanticFixture(languageId),{status,diagnostic,criterion='LANG-05',controlKind='NEGATIVE',...fixture}=negative[languageId];
 return {...base,adapterId:'registered-native-negative-control',fixture:structuredClone(fixture),positiveStatus:base.expectedStatus,expectedStatus:status,
  rejection:base.rejection,negative:true,criterion,controlKind,...(diagnostic?{diagnostic}:{})};
}

export function fixedCrossPlatformObjectFixture(languageId){
 if(!['c','cpp'].includes(languageId))throw Error('Unknown cross-platform object fixture');
 return {adapterId:'registered-cross-platform-object',module:'fixed-cross-platform-object',register:'registerCrossPlatformObjectToolchain',observe:'observeFixedCrossPlatformObject',fixture:fixedCrossPlatformObjectSource(languageId),expectedStatus:'CROSS_PLATFORM_OBJECT_OBSERVED',rejection:[],nativeLanguage:languageId,registerLanguage:true,fixedObject:true};
}

export function fixedGoCrossImageFixture(languageId){
 if(languageId!=='go')throw Error('Unknown cross-platform image fixture');
 return {adapterId:'registered-cross-platform-image',module:'fixed-go-cross-image',register:'registerGoCrossImageToolchain',observe:'observeFixedGoCrossImage',fixture:fixedGoCrossImageSource(),expectedStatus:'FIXED_GO_CROSS_IMAGES_OBSERVED',rejection:[],nativeLanguage:'go',fixedImage:true};
}
