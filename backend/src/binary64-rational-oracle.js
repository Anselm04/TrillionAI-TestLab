// Independent exact BigInt rational arithmetic for finite binary64
// round-to-nearest, ties-to-even. No native floating point arithmetic.
const signBit=1n<<63n,fracMask=(1n<<52n)-1n,inf=0x7ff0000000000000n;
const hex=x=>x.toString(16).padStart(16,'0');
const bits=x=>x===0n?0:x.toString(2).length;
function bound(n,d){if(typeof n!=='bigint'||typeof d!=='bigint'||d<=0n||bits(n<0n?-n:n)>4096||bits(d)>4096)throw Error('Bounded exact rational required');}
function rounded(n,d){let q=n/d,r=n%d;if(2n*r>d||(2n*r===d&&(q&1n)))q++;return q;}
function scale(n,d,e){return e>=0?rounded(n<<BigInt(e),d):rounded(n,d<<BigInt(-e));}
export function roundBinary64(numerator,denominator,{negativeZero=false}={}){
 bound(numerator,denominator);
 const negative=numerator<0n||(numerator===0n&&negativeZero),sign=negative?signBit:0n,n=numerator<0n?-numerator:numerator,d=denominator;
 if(n===0n)return hex(sign);
 let e=bits(n)-bits(d);
 const less=e>=0?n<(d<<BigInt(e)):(n<<BigInt(-e))<d;if(less)e--;
 if(e>1023)return hex(sign|inf);
 if(e<-1022){
  const significand=scale(n,d,1074);return hex(sign|significand); // min-normal boundary uses bit 52.
 }
 let significand=scale(n,d,52-e);
 if(significand===(1n<<53n)){significand>>=1n;e++;}
 if(e>1023)return hex(sign|inf);
 if(significand<(1n<<52n)||significand>=(1n<<53n))throw Error('Invalid normal significand');
 return hex(sign|(BigInt(e+1023)<<52n)|(significand&fracMask));
}
export function finiteBinary64Rational(encoding){
 if(typeof encoding!=='string'||!/^[0-9a-f]{16}$/.test(encoding))throw Error('Exact binary64 encoding required');
 const word=BigInt('0x'+encoding),negative=Boolean(word&signBit),exp=Number((word>>52n)&0x7ffn),fraction=word&fracMask;
 if(exp===2047)throw Error('Nonfinite rational');
 let n=exp===0?fraction:(1n<<52n)|fraction,d=1n,shift=exp===0?-1074:exp-1023-52;
 if(shift>=0)n<<=BigInt(shift);else d<<=BigInt(-shift);
 return {n:negative?-n:n,d,negativeZero:negative&&n===0n};
}
const add=(a,b)=>({n:a.n*b.d+b.n*a.d,d:a.d*b.d});
const sub=(a,b)=>add(a,{n:-b.n,d:b.d});
const round=r=>roundBinary64(r.n,r.d);
const midpoint=(a,b)=>{const s=add(a,b);return {n:s.n,d:s.d*2n};};
function compareSquareWithTwo(r){const lhs=r.n*r.n,rhs=2n*r.d*r.d;return lhs<rhs?-1:lhs>rhs?1:0;}
export function deriveFixedNumericalOracle(){
 const tenth=finiteBinary64Rational(roundBinary64(1n,10n)),fifth=finiteBinary64Rational(roundBinary64(1n,5n)),big=finiteBinary64Rational(roundBinary64(10000000000000000n,1n));
 const roundedPlus=finiteBinary64Rational(round(add(big,{n:1n,d:1n}))),largest=finiteBinary64Rational('7fefffffffffffff'),tiny=finiteBinary64Rational('0000000000000001');
 // Check sqrt(2) against the exact squares of the adjacent midpoint
 // rationals, rather than using a floating-point square root.
 const sqrt='3ff6a09e667f3bcd',root=finiteBinary64Rational(sqrt),lower=finiteBinary64Rational(hex(BigInt('0x'+sqrt)-1n)),upper=finiteBinary64Rational(hex(BigInt('0x'+sqrt)+1n));
 if(compareSquareWithTwo(midpoint(lower,root))>=0||compareSquareWithTwo(midpoint(root,upper))<=0)throw Error('sqrt-two rounding interval not confirmed');
 return {'decimal-sum':round(add(tenth,fifth)),cancellation:round(sub(roundedPlus,big)),'sqrt-two':sqrt,'one-third':roundBinary64(1n,3n),overflow:roundBinary64(largest.n*2n,largest.d),underflow:roundBinary64(tiny.n,tiny.d*2n),'negative-zero':roundBinary64(0n,1n,{negativeZero:true}),'integer-as-double':roundBinary64(9007199254740993n,1n)};
}
