/* SHA-256 compression throughput bench.
   Measures SHA256_Transform (one 64-byte block compression) rate, chained,
   single thread. This is the unit the SPHINCS-Parameters cost model counts:
   one hash/PRF call on 16-byte values = 1 compression (verified: ring build
   call count m(c+2)+Dm(c+1)+(m-1) equals final_nums "ring build" exactly). */
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

static double now_s(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return ts.tv_sec+ts.tv_nsec*1e-9; }

int main(void){
    SHA256_CTX ctx; SHA256_Init(&ctx);
    unsigned char block[64]; memset(block,0x5a,sizeof block);
    /* warmup */
    for(int i=0;i<100000;i++) SHA256_Transform(&ctx,block);
    double t0=now_s();
    long n=0;
    while(now_s()-t0 < 3.0){
        for(int i=0;i<100000;i++){ SHA256_Transform(&ctx,block); block[0]^=(unsigned char)ctx.h[0]; }
        n+=100000;
    }
    double dt=now_s()-t0;
    printf("SHA256_Transform compressions: %ld in %.3f s = %.0f comp/s (single thread)\n", n, dt, n/dt);
    printf("checksum h0=%08x\n", ctx.h[0]);
    /* implied times for the paper's compression counts */
    double rate=n/dt;
    struct { const char*name; long comp; } rows[]={
        {"draft sign",1707229},{"ring 1x sign",1682902},{"ring 1x (3 tracked)",1702437},
        {"BGS-CC sign",1657174},{"ring 8x sign",13435055},{"ring 8x build only",3718486},
        {"draft verify",1578},{"ring 8x verify",1570},{"ring 1x verify",1406}};
    for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)
        printf("%-22s %10ld comp -> %.4f s\n", rows[i].name, rows[i].comp, rows[i].comp/rate);
    return 0;
}
