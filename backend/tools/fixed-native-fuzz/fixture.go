package main
import (
 "encoding/hex"
 "encoding/json"
 "os"
)
func decode(a []byte) []any {
 if len(a)<4{return []any{"SHORT"}}
 if a[0]!=81{return []any{"MAGIC"}}
 if a[1]!=1&&a[1]!=2{return []any{"VERSION"}}
 if a[2]>12{return []any{"SIZE"}}
 if len(a)!=int(a[2])+4{return []any{"LENGTH"}}
 var checksum uint
 for _,n:=range a[:len(a)-1]{checksum=(checksum+uint(n))%256}
 if byte(checksum)!=a[len(a)-1]{return []any{"CHECKSUM"}}
 payload:=a[3:len(a)-1]
 if a[1]==1 {
  if len(payload)==0{return []any{"EMPTY"}}
  total:=0
  for _,n:=range payload{total+=int(n)}
  return []any{"TOTAL",total}
 }
 if len(payload)%2!=0{return []any{"PAIR_LENGTH"}}
 value:=0
 for i:=0;i<len(payload);i+=2{
  if payload[i]==0{return []any{"ZERO_WEIGHT"}}
  value+=int(payload[i])*int(payload[i+1])
 }
 return []any{"WEIGHTED",value}
}
// END_FIXED_DECODER
func main(){
 if len(os.Args)!=2||len(os.Args[1])>48{os.Exit(2)}
 a,err:=hex.DecodeString(os.Args[1]);if err!=nil{os.Exit(2)}
 if json.NewEncoder(os.Stdout).Encode(decode(a))!=nil{os.Exit(2)}
}
