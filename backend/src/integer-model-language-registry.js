// Single support inventory for analysis, protected sample binding and staged
// admission. Adding a language cannot silently omit its independent reviewer.
export const integerModelExtensions=Object.freeze({javascript:'js',typescript:'ts',python:'py',go:'go',c:'c',cpp:'cpp',java:'java',csharp:'cs',dart:'dart',rust:'rs',swift:'swift',kotlin:'kt',scala:'scala',zig:'zig',fortran:'f90',lua:'lua',php:'php',ruby:'rb'});
export const integerModelLanguages=Object.freeze(Object.keys(integerModelExtensions));
export const nativeIntegerModelLanguages=Object.freeze(integerModelLanguages.filter(l=>l!=='javascript'&&l!=='typescript'));
export const integerModelPipelineLimit=integerModelLanguages.length;
