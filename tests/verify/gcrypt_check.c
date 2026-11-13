#include <gcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Cross-check helper for tests/verify/test_guix_gcrypt.py, built in WSL against libgcrypt.
 *   gcrypt_check verify SIG DATA KEY    exit 0 and print OK when gcry_pk_verify accepts
 *   gcrypt_check sign DATA SIG KEY      generate an Ed25519 ecdsa key (rfc6979), sign DATA, write SIG and KEY
 * Files hold sexps in canonical or advanced form. Test tool only; the key is thrown away. */
static void die(const char*m, gcry_error_t e){fprintf(stderr,"%s: %s\n",m,gcry_strerror(e));exit(2);}
static gcry_sexp_t rd(const char*p){FILE*f=fopen(p,"rb");char b[4096];size_t n=fread(b,1,sizeof b,f);fclose(f);gcry_sexp_t s;gcry_error_t e=gcry_sexp_new(&s,b,n,1);if(e)die("parse",e);return s;}
int main(int c,char**v){
 gcry_check_version(NULL);
 gcry_control(GCRYCTL_DISABLE_SECMEM,0);gcry_control(GCRYCTL_INITIALIZATION_FINISHED,0);
 if(!strcmp(v[1],"verify")){ gcry_sexp_t sig=rd(v[2]),data=rd(v[3]),key=rd(v[4]);
   gcry_error_t e=gcry_pk_verify(sig,data,key); printf("%s\n", e?gcry_strerror(e):"OK"); return e?1:0;}
 if(!strcmp(v[1],"sign")){ /* sign: data file */
   gcry_sexp_t parms,kp,data=rd(v[2]);
   gcry_error_t e=gcry_sexp_build(&parms,NULL,"(genkey (ecc (curve Ed25519) (flags rfc6979)))");
   if(e)die("build",e);
   e=gcry_pk_genkey(&kp,parms);if(e)die("genkey",e);
   gcry_sexp_t sk=gcry_sexp_find_token(kp,"private-key",0), pk=gcry_sexp_find_token(kp,"public-key",0);
   gcry_sexp_t sig; e=gcry_pk_sign(&sig,data,sk); if(e)die("sign",e);
   char b[4096]; size_t n;
   n=gcry_sexp_sprint(sig,GCRYSEXP_FMT_CANON,b,sizeof b); FILE*f=fopen(v[3],"wb");fwrite(b,1,n,f);fclose(f);
   n=gcry_sexp_sprint(pk,GCRYSEXP_FMT_CANON,b,sizeof b); f=fopen(v[4],"wb");fwrite(b,1,n,f);fclose(f);
   return 0;}
 return 3;}
