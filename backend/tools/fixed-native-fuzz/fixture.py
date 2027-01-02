import sys,json

def decode(a):
    if len(a)<4:
        return ['SHORT']
    if a[0]!=81:
        return ['MAGIC']
    if a[1] not in (1,2):
        return ['VERSION']
    if a[2]>12:
        return ['SIZE']
    if len(a)!=a[2]+4:
        return ['LENGTH']
    if sum(a[:-1])%256!=a[-1]:
        return ['CHECKSUM']
    payload=a[3:-1]
    if a[1]==1:
        if not payload:
            return ['EMPTY']
        return ['TOTAL',sum(payload)]
    if len(payload)%2:
        return ['PAIR_LENGTH']
    value=0
    for i in range(0,len(payload),2):
        if payload[i]==0:
            return ['ZERO_WEIGHT']
        value+=payload[i]*payload[i+1]
    return ['WEIGHTED',value]

cfg=json.load(open(sys.argv[1],encoding='utf-8'))
state=cfg['seed']
def next_int():
    global state
    state^=(state<<13)&0xffffffff
    state^=state>>17
    state^=(state<<5)&0xffffffff
    state&=0xffffffff
    return state
def mutate(a):
    b=list(a);mode=next_int()%5;i=next_int()%max(1,len(b));v=next_int()%256
    if mode==0 and b:
        b[i]^=1<<(next_int()%8)
    elif mode==1 and b:
        b.pop(i)
    elif mode==2 and len(b)<24:
        b.insert(i,v)
    elif mode==3 and b:
        b[i]=v
    elif len(b)<24:
        b.append(v)
    if len(b)>=4 and next_int()%2==0:
        b[-1]=sum(b[:-1])%256
    return b
corpus=[];seen=set();covered=set();rows=[]
for i in range(cfg['maxCases']):
    if i<len(cfg['seeds']):
        a=cfg['seeds'][i]
    else:
        for k in range(32):
            a=mutate(corpus[next_int()%len(corpus)])
            if bytes(a).hex() not in seen:
                break
    hx=bytes(a).hex()
    if hx in seen:
        continue
    seen.add(hx);ranges=set()
    def trace(frame,event,arg):
        if frame.f_code is decode.__code__ and event=='line':
            ranges.add(str(frame.f_lineno))
        return trace
    sys.settrace(trace)
    try:
        value=decode(a)
    finally:
        sys.settrace(None)
    gain=ranges-covered
    if gain or not corpus:
        corpus.append(a);covered.update(gain)
    rows.append(dict(hex=hx,value=value,ranges=sorted(ranges),gain=len(gain)))
print(json.dumps(dict(rows=rows,covered=len(covered),corpus=len(corpus)),separators=(',',':')))
