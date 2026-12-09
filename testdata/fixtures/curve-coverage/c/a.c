#include <openssl/evp.h>
void f(void) {
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime192v1);
  EC_KEY *k2 = EC_KEY_new_by_curve_name(NID_secp256k1);
  EC_KEY *k3 = EC_KEY_new_by_curve_name(NID_brainpoolP256r1);
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL);
  EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL);
  EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL);
  crypto_sign_keypair(pk, sk);
  blst_sign_pk_in_g1(out, hash, sk);
  EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_id(NID_id_GostR3410_2012_256, NULL);
  mclBn_init(MCL_BN254, MCLBN_COMPILED_TIME_VAR);
  EC_GROUP *gr = EC_GROUP_new_by_curve_name(NID_secp521r1);
}
