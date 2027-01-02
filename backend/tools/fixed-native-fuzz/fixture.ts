interface Array<T> { length:number; [index:number]:T }
declare const module: { exports: (input:number[]) => (string|number)[] };
function decode(a: number[]): (string|number)[] {
 if(a.length<4){
  return ['SHORT'];
 }
 if(a[0]!==81){
  return ['MAGIC'];
 }
 if(a[1]!==1&&a[1]!==2){
  return ['VERSION'];
 }
 if(a[2]>12){
  return ['SIZE'];
 }
 if(a.length!==a[2]+4){
  return ['LENGTH'];
 }
 let sum=0;
 for(let i=0;i<a.length-1;i++)sum=(sum+a[i])&255;
 if(sum!==a[a.length-1]){
  return ['CHECKSUM'];
 }
 if(a[1]===1){
  if(a[2]===0){
   return ['EMPTY'];
  }
  let total=0;
  for(let i=3;i<a.length-1;i++)total+=a[i];
  return ['TOTAL',total];
 }
 if(a[2]%2!==0){
  return ['PAIR_LENGTH'];
 }
 let value=0;
 for(let i=3;i<a.length-1;i+=2){
  if(a[i]===0){
   return ['ZERO_WEIGHT'];
  }
  value+=a[i]*a[i+1];
 }
 return ['WEIGHTED',value];
}
module.exports=decode;
