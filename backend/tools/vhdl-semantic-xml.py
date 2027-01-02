"""Project bounded GHDL-native semantic XML; no VHDL execution or elaboration."""
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

class Unsupported(Exception):
    pass

def require(condition):
    if not condition:raise Unsupported()

def analyze(xml_raw,source):
    require(len(xml_raw)<=1024*1024 and b"<!DOCTYPE" not in xml_raw and b"<!ENTITY" not in xml_raw)
    root=ET.fromstring(xml_raw)
    require(root.tag=="root")
    nodes=list(root.iter())
    require(len(nodes)<=30000)
    source_nodes={}
    std_types={}
    for n in nodes:
        if n.get("file")=="fixture.vhd" and n.get("id"):
            key=n.get("id")
            require(key not in source_nodes)
            source_nodes[key]=n
        if n.get("file")=="*std_standard*" and n.get("kind") in ("subtype_declaration","type_declaration") and n.get("identifier") in ("integer","boolean"):
            t=n.find("subtype_indication") if n.get("kind")=="subtype_declaration" else n.find("type_definition")
            if t is not None and t.get("id"):
                require(t.get("id") not in std_types or std_types[t.get("id")]==n.get("identifier"))
                std_types[t.get("id")]=n.get("identifier")
    require(0<len(source_nodes)<=2048 and std_types)
    rows=source.split("\n");starts=[0]
    for line in rows[:-1]:starts.append(starts[-1]+len(line)+1)
    def span(n):
        line=int(n.get("line","0"));col=int(n.get("col","0"));name=n.get("identifier")
        require(name and 1<=line<=len(rows) and 1<=col<=len(rows[line-1]) and rows[line-1][col-1:col-1+len(name)]==name)
        start=starts[line-1]+col-1
        return dict(path="fixture.vhd",startByte=start,endByte=start+len(name))
    def ref(n,tag):
        child=n.find(tag)
        return child.get("ref") if child is not None else None
    def native_type(n,tag="type"):
        result=std_types.get(ref(n,tag));require(result is not None)
        return result
    declarations={};references=[];calls=[]
    for key,n in source_nodes.items():
        kind=n.get("kind")
        if kind not in ("interface_signal_declaration","interface_constant_declaration","function_declaration"):continue
        name=n.get("identifier");r=span(n);identity="fixture.vhd:"+str(r["startByte"])+":"+str(r["endByte"])
        if kind=="interface_signal_declaration":
            mode=n.get("mode");require(mode in ("in","out"))
            d=dict(id=identity,kind="PORT",name=name,type=native_type(n),mode=mode,range=r,parameters=None)
        elif kind=="interface_constant_declaration":
            d=dict(id=identity,kind="PARAMETER",name=name,type=native_type(n),mode=None,range=r,parameters=None)
        else:
            params=n.find("interface_declaration_chain");require(params is not None)
            d=dict(id=identity,kind="FUNCTION",name=name,type=native_type(n,"return_type"),mode=None,range=r,parameters=[native_type(p) for p in params])
        require(len(declarations)<256)
        declarations[key]=d
    require(declarations and any(d["kind"]=="PORT" for d in declarations.values()))
    for key,n in source_nodes.items():
        kind=n.get("kind")
        if kind=="simple_name":
            target=ref(n,"named_entity")
            if target in declarations:
                d=declarations[target];r=span(n);require(n.get("identifier")==d["name"] and native_type(n)==d["type"])
                references.append(dict(declarationId=d["id"],kind="FUNCTION_REFERENCE" if d["kind"]=="FUNCTION" else "SIGNAL_OR_PARAMETER_REFERENCE",type=d["type"],range=r))
            elif n.get("identifier") not in ("integer","boolean","fixture"):
                raise Unsupported()
        elif kind=="function_call":
            prefix=n.find("prefix");require(prefix is not None)
            target=ref(prefix,"named_entity");require(target in declarations and declarations[target]["kind"]=="FUNCTION")
            d=declarations[target];params=n.find("parameter_association_chain");require(params is not None)
            actuals=[]
            for assoc in params:
                actual=assoc.find("actual");require(actual is not None);actuals.append(native_type(actual))
            require(actuals==d["parameters"] and native_type(n)==d["type"])
            calls.append(dict(targetId=d["id"],returnType=d["type"],argumentTypes=actuals,range=span(prefix)))
    require(len(references)<=512 and len(calls)<=128)
    key=lambda x:x["range"]["startByte"]
    return dict(status="SEMANTICS_OBSERVED",declarations=sorted(declarations.values(),key=key),
                references=sorted(references,key=key),calls=sorted(calls,key=key))

def main():
    try:
        require(len(sys.argv)==3)
        artifact=Path(sys.argv[1]);source=Path(sys.argv[2])
        require(artifact.stat().st_size<=1024*1024 and source.stat().st_size<=8192)
        result=analyze(artifact.read_bytes(),source.read_text(encoding="ascii"))
    except (Unsupported,ET.ParseError,ValueError,KeyError,TypeError,RecursionError,MemoryError,IndexError):
        result=dict(status="UNSUPPORTED_SOURCE")
    print(json.dumps(result,separators=(",",":")))
if __name__=="__main__":main()
