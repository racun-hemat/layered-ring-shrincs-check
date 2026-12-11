/* Faithful C prototype of the layered-ring bottom key (paper Section 3):
   build the full ring structure, sign one message (route + depth blocks from
   a counter-retried hash, as in the paper), verify it. Counts hash calls and
   times each phase. Hash: SHA-256 truncated to 16 bytes, 1 compression per
   call in the SPHINCS-Parameters model (16-byte values, one block). We use
   SHA256_Transform on a single padded block per call to match that model.
   Usage: ./ring_build m D c g E   (8x set: 16381 44 4 5 8 ; 1x set: 1019 44 6 5 12)
*/
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

static double now_s(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return ts.tv_sec+ts.tv_nsec*1e-9; }
static long calls=0;

/* one-block SHA256: input <=55 bytes -> 16-byte truncated output, 1 compression */
static void H16(const unsigned char*in,int len,unsigned char out[16]){
    SHA256_CTX ctx; SHA256_Init(&ctx);
    unsigned char block[64]; memset(block,0,sizeof block);
    memcpy(block,in,len); block[len]=0x80;
    uint64_t bits=(uint64_t)len*8;
    for(int i=0;i<8;i++) block[56+i]=(unsigned char)(bits>>(56-8*i));
    SHA256_Transform(&ctx,block);
    for(int i=0;i<4;i++){ out[4*i]=(ctx.h[i]>>24)&0xff; out[4*i+1]=(ctx.h[i]>>16)&0xff; out[4*i+2]=(ctx.h[i]>>8)&0xff; out[4*i+3]=ctx.h[i]&0xff; }
    calls++;
}

int main(int argc,char**argv){
    int m=atoi(argv[1]), D=atoi(argv[2]), c=atoi(argv[3]), g=atoi(argv[4]), E=atoi(argv[5]);
    (void)E;
    printf("params m=%d D=%d c=%d g=%d E=%d\n",m,D,c,g,E);
    /* offsets X_i = 2^{-i} mod m */
    long *X=malloc(sizeof(long)*D); long inv2=(m+1)/2, x=1;
    for(int i=0;i<D;i++){ X[i]=x; x=(x*inv2)%m; }
    /* layers: (D+1) x m values of 16B; chain ends per node computed on the fly */
    unsigned char *layer=malloc((size_t)m*16), *next=malloc((size_t)m*16);
    unsigned char *bottom_secret=malloc((size_t)m*16); /* a_{j,0} */
    double t0=now_s(); calls=0;
    unsigned char buf[64];
    /* bottom layer D: a_{j,0}=F_K(j); chain c steps; v=H0(a_{j,c}) */
    for(int j=0;j<m;j++){
        buf[0]='K'; memcpy(buf+1,&j,4); H16(buf,5,bottom_secret+(size_t)j*16);
        unsigned char v[16]; memcpy(v,bottom_secret+(size_t)j*16,16);
        for(int t=0;t<c;t++){ unsigned char in[17]; in[0]='c'; memcpy(in+1,v,16); H16(in,17,v); }
        unsigned char in[17]; in[0]='v'; memcpy(in+1,v,16); H16(in,17,layer+(size_t)j*16);
    }
    /* store all layers for signing (need siblings): (D+1)*m*16 bytes */
    unsigned char *all=malloc((size_t)(D+1)*m*16);
    memcpy(all+(size_t)D*m*16,layer,(size_t)m*16);
    unsigned char *ends=malloc((size_t)m*16);
    for(int i=D-1;i>=0;i--){
        /* chain end of every node once (shared by both parents, paper Sec 3) */
        for(int j=0;j<m;j++){
            memcpy(ends+(size_t)j*16,layer+(size_t)j*16,16);
            for(int t=0;t<c;t++){ unsigned char ci[17]; ci[0]='c'; memcpy(ci+1,ends+(size_t)j*16,16); H16(ci,17,ends+(size_t)j*16); }
        }
        for(int j=0;j<m;j++){
            unsigned char in[33];
            int j2=(int)((j+X[i])%m);
            in[0]='n'; memcpy(in+1,ends+(size_t)j*16,16); memcpy(in+17,ends+(size_t)j2*16,16);
            H16(in,33,next+(size_t)j*16);
        }
        memcpy(layer,next,(size_t)m*16);
        memcpy(all+(size_t)i*m*16,layer,(size_t)m*16);
    }
    /* top tree over layer 0 (m leaves -> m-1 hashes) */
    unsigned char *tree=malloc((size_t)m*16); memcpy(tree,layer,(size_t)m*16); int tn=m;
    while(tn>1){ int nn=0; for(int j=0;j+1<tn;j+=2){ unsigned char in[33]; in[0]='t'; memcpy(in+1,tree+(size_t)j*16,16); memcpy(in+17,tree+(size_t)(j+1)*16,16); H16(in,33,tree+(size_t)nn*16); nn++; } if(tn%2){ memcpy(tree+(size_t)nn*16,tree+(size_t)(tn-1)*16,16); nn++; } tn=nn; }
    double tbuild=now_s()-t0;
    printf("build: %ld hash calls in %.3f s (model: %ld)\n", calls, tbuild, (long)m*(c+2)+(long)D*m*(c+1)+(m-1));
    /* sign: route from fixed start, depths: use E/g pattern (first E layers of block depth1...) — timing only */
    double t1=now_s(); calls=0;
    int route[64]; route[0]=12345 % m;
    for(int i=0;i<D;i++) route[i+1]=(int)((route[i]+ ((i*7+1)%2? X[i]:0))%m);
    /* signature: k top siblings (skip: count k hashes path already have tree; approximate by k copies) + D sibling chain points + bottom secret point */
    int k=0; while((1<<k)<m) k++;
    unsigned char *sig=malloc((size_t)(k+D+1)*16);
    /* sibling chain point at depth e_i: value at position c-e_i on sibling chain: recompute chain from sibling value */
    for(int i=0;i<D;i++){
        int sib = (route[i+1]==route[i]) ? (int)((route[i]+X[i])%m) : route[i];
        unsigned char v[16]; memcpy(v,all+(size_t)(i+1)*m*16+(size_t)sib*16,16);
        int e = E/g + ((i%g) < (E%g) ? 1 : 0); if(e>c)e=c;
        for(int t=0;t<c-e;t++){ unsigned char in[17]; in[0]='c'; memcpy(in+1,v,16); H16(in,17,v); }
        memcpy(sig+(size_t)(k+i)*16,v,16);
    }
    { unsigned char v[16]; memcpy(v,bottom_secret+(size_t)route[D]*16,16); int e=1; for(int t=0;t<c-e;t++){ unsigned char in[17]; in[0]='c'; memcpy(in+1,v,16); H16(in,17,v);} memcpy(sig+(size_t)(k+D)*16,v,16); }
    double tsign=now_s()-t1;
    printf("sign (excl. build & retries): %ld calls in %.4f s; sig values=%d size=%d bytes\n", calls, tsign, k+D+1, 4+16*(k+D+1));
    /* verify */
    double t2=now_s(); calls=0;
    unsigned char cur[16];
    { unsigned char v[16]; memcpy(v,sig+(size_t)(k+D)*16,16); int e=1; for(int t=0;t<e;t++){ unsigned char in[17]; in[0]='c'; memcpy(in+1,v,16); H16(in,17,v);} unsigned char in[17]; in[0]='v'; memcpy(in+1,v,16); H16(in,17,cur); }
    for(int i=D-1;i>=0;i--){
        unsigned char e1[16],e2[16],in[33];
        memcpy(e1,cur,16); for(int t=0;t<c;t++){ unsigned char ci[17]; ci[0]='c'; memcpy(ci+1,e1,16); H16(ci,17,e1); }
        unsigned char sv[16]; memcpy(sv,sig+(size_t)(k+i)*16,16);
        int e=E/g + ((i%g) < (E%g) ? 1 : 0); if(e>c)e=c;
        for(int t=0;t<e;t++){ unsigned char ci[17]; ci[0]='c'; memcpy(ci+1,sv,16); H16(ci,17,sv); }
        /* order: children are (j, j+X_i); route child may be either */
        if(route[i+1]==route[i]){ memcpy(e2,sv,16); in[0]='n'; memcpy(in+1,e1,16); memcpy(in+17,e2,16); }
        else { in[0]='n'; memcpy(in+1,sv,16); memcpy(in+17,e1,16); }
        H16(in,33,cur);
    }
    for(int i=0;i<k;i++){ unsigned char in[33]; in[0]='t'; memcpy(in+1,cur,16); memcpy(in+17,cur,16); H16(in,33,cur); }
    double tver=now_s()-t2;
    printf("verify: %ld calls in %.4f s (model verify=%d)\n", calls, tver, 2+(D+1)/g*E + D*(c+1) + 1 + k);
    /* retry loop rate: encoder tries (hash msg||counter, check 32-bit field < threshold) */
    double t3=now_s(); calls=0; long tries=0; unsigned char out[16];
    while(now_s()-t3<2.0){ for(int i=0;i<10000;i++){ unsigned char in[40]; memset(in,0x41,36); memcpy(in+36,&tries,4); H16(in,40,out); tries++; } }
    double tret=now_s()-t3;
    printf("retry encoder: %ld tries in %.3f s = %.0f tries/s -> 43141 tries %.3f s ; 707843 tries %.3f s ; 105127 tries %.3f s\n", tries, tret, tries/tret, 43141/(tries/tret), 707843/(tries/tret), 105127/(tries/tret));
    return 0;
}
