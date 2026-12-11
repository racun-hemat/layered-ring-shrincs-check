#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static double now_s(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return ts.tv_sec+ts.tv_nsec*1e-9; }
int main(void){
  unsigned char in[55], out[32]; memset(in,0x41,sizeof in);
  EVP_MD_CTX *ctx=EVP_MD_CTX_new();
  double t0=now_s(); long n=0;
  while(now_s()-t0<3.0){ for(int i=0;i<10000;i++){ unsigned int l; EVP_DigestInit_ex(ctx,EVP_sha256(),NULL); EVP_DigestUpdate(ctx,in,55); EVP_DigestFinal_ex(ctx,out,&l); in[0]^=out[0]; } n+=10000; }
  double dt=now_s()-t0;
  printf("EVP SHA256 55B msgs: %ld in %.3f s = %.0f hash/s (=comp/s, 1 block each)\n",n,dt,n/dt);
  return 0;
}
