"""Only a repository-owned synthetic AST transformation is admitted."""
import ast
import dis
import hashlib
import json
import pathlib
import sys
import types

SOURCE = b'def transform(x):\n    return (x + 2) * 3\n'
def digest(data):
    return hashlib.sha256(data).hexdigest()
def span(node):
    return [node.lineno,node.end_lineno,node.col_offset,node.end_col_offset]
def call_span(instructions):
    matches=[i for i in instructions if i.opname=='LOAD_GLOBAL' and i.argval=='generated_offset']
    if len(matches)!=1:
        raise ValueError('generated link missing')
    p=matches[0].positions
    return [p.lineno,p.end_lineno,p.col_offset,p.end_col_offset]
def functions(code):
    fs=[v for v in code.co_consts if isinstance(v,types.CodeType)]
    if [f.co_name for f in fs]!=['transform','generated_offset']:
        raise ValueError('fixed functions required')
    return fs
def shape(f):
    return [[i.opname,i.argval] for i in dis.get_instructions(f) if i.opname!='RESUME']
def transform(source,changed=False):
    tree=ast.parse(source,filename='fixture.py')
    target=tree.body[0].body[0].value.left.right
    origin=span(target)
    if origin!=[2,2,16,17] or target.value!=2:
        raise ValueError('fixture origin mismatch')
    call=ast.copy_location(ast.Call(func=ast.Name(id='generated_offset',ctx=ast.Load()),args=[],keywords=[]),target)
    ast.copy_location(call.func,target)
    if changed:
        call.col_offset+=1
        call.end_col_offset+=1
        call.func.col_offset+=1
        call.func.end_col_offset+=1
    tree.body[0].body[0].value.left.right=call
    helper=ast.parse('def generated_offset():\n    return 2\n').body[0]
    ast.increment_lineno(helper,100)
    tree.body.append(helper)
    ast.fix_missing_locations(tree)
    return tree,origin
def main():
    if sys.version_info[:3]!=(3,12,8):
        raise ValueError('pinned runtime required')
    if sys.argv[1:]==['--pins']:
        print(json.dumps({'astPath':str(pathlib.Path(ast.__file__).resolve())}))
        return
    if len(sys.argv)!=2:
        raise ValueError('source scope')
    path=pathlib.Path(sys.argv[1])
    if path.name!='fixture.py' or path.read_bytes()!=SOURCE:
        raise ValueError('exact fixture required')
    tree,origin=transform(SOURCE)
    code=compile(tree,'fixture.py','exec',dont_inherit=True,optimize=0)
    native=functions(code)
    mapped=call_span(dis.get_instructions(native[0]))
    generated=ast.unparse(tree)+'\n'
    reparsed=ast.parse(generated,filename='generated.py')
    generated_span=span(reparsed.body[0].body[0].value.left.right.func)
    emitted=functions(compile(reparsed,'generated.py','exec',dont_inherit=True,optimize=0))
    mutation,_=transform(SOURCE,True)
    mutant=functions(compile(mutation,'fixture.py','exec',dont_inherit=True,optimize=0))
    helper_line=native[1].co_firstlineno
    original=ast.get_source_segment(SOURCE.decode(),ast.parse(SOURCE).body[0].body[0].value.left.right)
    if mapped!=origin or original!='2' or helper_line<=len(SOURCE.splitlines()) or generated_span!=call_span(dis.get_instructions(emitted[0])) or [shape(x) for x in native]!=[shape(x) for x in emitted]:
        raise ValueError('AST origin or emitted shape mismatch')
    mutant_span=call_span(dis.get_instructions(mutant[0]))
    if mutant_span==origin or shape(mutant[0])!=shape(native[0]):
        raise ValueError('origin mutation not detected')
    projection={'originalSpan':origin,'nativeCallSpan':mapped,'emittedCallSpan':generated_span,'syntheticHelperLine':helper_line,'mutationSpan':mutant_span,
                'generatedSha256':digest(generated.encode()),'nativeShapeSha256':digest(json.dumps([shape(x) for x in native],separators=(',',':')).encode()),
                'codeDigests':[digest(x.co_code) for x in native]}
    print(json.dumps(projection,separators=(',',':')))
if __name__=='__main__':
    main()
