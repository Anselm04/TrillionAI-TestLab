# Native R lexical scope and bytecode intelligence

The enrolled native R parser provides exact physical terminal symbol
coordinates for a bounded sequence of closed, nonrecursive scalar function
definitions. A private base-parent environment constructs only admitted
function closures; their bodies are never invoked. Native codetools
free-variable and global-function observations and native bytecode compiler
GETVAR, SETVAR and GETFUN operations independently match the admitted
function scopes, local assignments, and direct calls.

The compiler and codetools package artifacts are fingerprinted. Actual
R 4.3.3 and 4.5.0 positive/negative controls pass. Native free variables
in the closed environment are reported explicitly, not treated as general
R compiler type rejection. Dynamic type inference remains missing.
The grammar refuses arbitrary evaluation, external calls, recursion and
foreign code. No customer function execution or deployment.
