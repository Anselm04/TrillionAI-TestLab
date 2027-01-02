#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void decode(const uint8_t *a, size_t n) {
  if(n<4) {
    puts("[\"SHORT\"]");
    return;
  }
  if(a[0]!=81) {
    puts("[\"MAGIC\"]");
    return;
  }
  if(a[1]!=1 && a[1]!=2) {
    puts("[\"VERSION\"]");
    return;
  }
  if(a[2]>12) {
    puts("[\"SIZE\"]");
    return;
  }
  if(n!=(size_t)a[2]+4) {
    puts("[\"LENGTH\"]");
    return;
  }
  unsigned checksum=0;
  for(size_t i=0;i<n-1;i++) checksum=(checksum+a[i])%256;
  if(checksum!=a[n-1]) {
    puts("[\"CHECKSUM\"]");
    return;
  }
  if(a[1]==1) {
    if(a[2]==0) {
      puts("[\"EMPTY\"]");
      return;
    }
    unsigned total=0;
    for(size_t i=3;i<n-1;i++) total+=a[i];
    printf("[\"TOTAL\",%u]\n",total);
    return;
  }
  if(a[2]%2!=0) {
    puts("[\"PAIR_LENGTH\"]");
    return;
  }
  unsigned value=0;
  for(size_t i=3;i<n-1;i+=2) {
    if(a[i]==0) {
      puts("[\"ZERO_WEIGHT\"]");
      return;
    }
    value+=(unsigned)a[i]*a[i+1];
  }
  printf("[\"WEIGHTED\",%u]\n",value);
}
/* END_FIXED_DECODER */
static int digit(char c) {
  if(c>='0' && c<='9')return c-'0';
  if(c>='a' && c<='f')return c-'a'+10;
  return -1;
}
int main(int argc,char **argv) {
  if(argc!=2)return 2;
  size_t len=strlen(argv[1]);
  if(len>48 || len%2)return 2;
  uint8_t bytes[24]={0};
  for(size_t i=0;i<len;i+=2) {
    int hi=digit(argv[1][i]),lo=digit(argv[1][i+1]);
    if(hi<0 || lo<0)return 2;
    bytes[i/2]=(uint8_t)(hi*16+lo);
  }
  decode(bytes,len/2);
  return 0;
}
