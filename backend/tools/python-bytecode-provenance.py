# Fixed, trusted CPython worker. The source fixture is compiled but never
# evaluated or imported. Marshal is used only on a just-built fixed artifact
# after exact header, path, size and source-custody validation.
import dis
import hashlib
import importlib.util
import json
import marshal
import opcode
import os
import pathlib
import py_compile
import sys
import types

SOURCE = b"""def branch(x):
    if x > 0:
        return x + 1
    return x - 1

def loop(n):
    total = 0
    for x in range(n):
        total += x
    return total

def safe_div(x):
    try:
        return 8 // x
    except ZeroDivisionError:
        return 0
"""
def sha(data):
    return hashlib.sha256(data).hexdigest()

def inspect(code):
    if not isinstance(code, types.CodeType) or code.co_filename != 'fixture.py':
        raise ValueError('code scope')
    rows = []
    instructions = tuple(dis.get_instructions(code, show_caches=False, adaptive=False))
    if not instructions or len(instructions) > 256 or len(code.co_code) > 4096:
        raise ValueError('instruction budget')
    offsets = {i.offset for i in instructions}
    branches = []
    for i in instructions:
        p = i.positions
        row = dict(offset=i.offset, opcode=i.opcode, opname=i.opname,
                   line=p.lineno, endLine=p.end_lineno, column=p.col_offset, endColumn=p.end_col_offset)
        if i.opcode in dis.hasjabs or i.opcode in dis.hasjrel:
            if not isinstance(i.argval, int) or i.argval not in offsets:
                raise ValueError('jump target')
            branches.append(dict(source=i.offset,target=i.argval))
        rows.append(row)
    exceptions = []
    for e in dis.Bytecode(code).exception_entries:
        if e.start not in offsets or e.end not in offsets and e.end != len(code.co_code) or e.target not in offsets or e.start >= e.end:
            raise ValueError('exception scope')
        exceptions.append(dict(start=e.start,end=e.end,target=e.target,depth=e.depth,lasti=e.lasti))
    lines = []
    cursor = 0
    for start,end,line in code.co_lines():
        if start != cursor or end < start or end > len(code.co_code):
            raise ValueError('line scope')
        lines.append(dict(start=start,end=end,line=line))
        cursor = end
    if cursor != len(code.co_code):
        raise ValueError('line coverage')
    return dict(name=code.co_name,qualname=code.co_qualname,args=code.co_argcount,
                firstLine=code.co_firstlineno,codeSha256=sha(code.co_code),instructions=rows,
                branches=branches,exceptions=exceptions,lines=lines)

def projection(code):
    children = tuple(c for c in code.co_consts if isinstance(c,types.CodeType))
    if [c.co_name for c in children] != ['branch','loop','safe_div'] or any(any(isinstance(x,types.CodeType) for x in c.co_consts) for c in children):
        raise ValueError('fixture code shape')
    return [inspect(code)] + [inspect(c) for c in children]

def main():
    if sys.version_info[:3] != (3,12,8):
        raise ValueError('runtime scope')
    if sys.argv[1:] == ['--pins']:
        modules = [dis, opcode, py_compile, importlib.util, types]
        candidates = [pathlib.Path(m.__file__).resolve() for m in modules] + [pathlib.Path(sys.executable).resolve()]
        print(json.dumps(dict(magic=importlib.util.MAGIC_NUMBER.hex(),sourceHash=importlib.util.source_hash(SOURCE).hex(),paths=sorted(set(str(p) for p in candidates)))))
        return
    if len(sys.argv) != 3:
        raise ValueError('input shape')
    source = pathlib.Path(sys.argv[1])
    output = pathlib.Path(sys.argv[2])
    if source.name != 'fixture.py' or output.name != 'fixture.pyc' or output.exists() or source.read_bytes() != SOURCE:
        raise ValueError('fixed source required')
    py_compile.compile(str(source),cfile=str(output),dfile='fixture.py',doraise=True,optimize=0,
                       invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
    b = output.read_bytes()
    if len(b) < 17 or len(b) > 32768 or b[:4] != importlib.util.MAGIC_NUMBER or int.from_bytes(b[4:8],'little') != 3 or b[8:16] != importlib.util.source_hash(SOURCE) or source.read_bytes() != SOURCE:
        raise ValueError('cache header')
    # Never deserialize external artifacts. This is only the file created by
    # py_compile above, in a private directory owned by the review process.
    archived = marshal.loads(b[16:])
    direct = compile(SOURCE,'fixture.py','exec',dont_inherit=True,optimize=0)
    from_archive, from_direct = projection(archived), projection(direct)
    if from_archive != from_direct:
        raise ValueError('projection mismatch')
    print(json.dumps(dict(status='FIXED_PYTHON_BYTECODE_MATCHED',magic=b[:4].hex(),flags=3,
      sourceHash=b[8:16].hex(),artifactSha256=sha(b),payloadSha256=sha(b[16:]),artifactBytes=len(b),
      code=from_archive),separators=(',',':')))

if __name__ == '__main__':
    try:
        main()
    except Exception:
        print(json.dumps(dict(status='BLOCKED',reason='PYTHON_BYTECODE_UNCONFIRMED')))
        sys.exit(1)
