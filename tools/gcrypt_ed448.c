/* Sign with Ed448 using libgcrypt, an implementation independent of OpenSSL (`cryptography`'s backend).
 *
 *   gcc tools/gcrypt_ed448.c -o gcrypt_ed448 -lgcrypt
 *   gcrypt_ed448 SECRET_HEX MESSAGE_HEX      prints  signature=<hex>  (114 octets: R then S)
 *
 * Used once, to make the Ed448 fixtures of tests/verify/test_jws_eddsa.py and of pgpenv's
 * tests/test_verification.py; it is not a test and nothing imports it. The secret is the key of the
 * RFC 8032 section 7.4 "Blank" test vector, which the RFC publishes, so no private key is hidden
 * anywhere. Built and run in WSL (libgcrypt 1.12.2, 2026-11-13).
 */
#include <gcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *what, gcry_error_t err) {
  fprintf(stderr, "%s: %s\n", what, gcry_strerror(err));
  exit(2);
}

static size_t unhex(const char *text, unsigned char *out, size_t cap) {
  size_t n = strlen(text) / 2;
  if (n > cap) exit(3);
  for (size_t i = 0; i < n; i++) {
    unsigned int byte;
    sscanf(text + 2 * i, "%2x", &byte);
    out[i] = (unsigned char)byte;
  }
  return n;
}

static void hex(const unsigned char *data, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", data[i]);
}

int main(int argc, char **argv) {
  if (argc != 3) return 3;
  gcry_check_version(NULL);
  gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
  gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
  unsigned char secret[64], message[4096];
  size_t slen = unhex(argv[1], secret, sizeof secret);
  size_t mlen = unhex(argv[2], message, sizeof message);

  gcry_sexp_t key, data, sig;
  gcry_error_t err = gcry_sexp_build(&key, NULL, "(private-key (ecc (curve Ed448) (flags eddsa) (d %b)))",
                                     (int)slen, secret);
  if (err) die("key", err);
  err = gcry_sexp_build(&data, NULL, "(data (flags eddsa) (hash-algo shake256) (value %b))", (int)mlen, message);
  if (err) die("data", err);
  err = gcry_pk_sign(&sig, data, key);
  if (err) die("sign", err);

  gcry_sexp_t eddsa = gcry_sexp_find_token(sig, "eddsa", 0);
  gcry_sexp_t r = gcry_sexp_find_token(eddsa, "r", 0), s = gcry_sexp_find_token(eddsa, "s", 0);
  size_t n;
  const char *rp = gcry_sexp_nth_data(r, 1, &n);
  unsigned char out[114];
  memset(out, 0, sizeof out);
  memcpy(out, rp, n > 57 ? 57 : n);
  const char *sp = gcry_sexp_nth_data(s, 1, &n);
  memcpy(out + 57, sp, n > 57 ? 57 : n);
  printf("signature=");
  hex(out, 114);
  printf("\n");
  return 0;
}
