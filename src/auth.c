
#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <argon2.h>
#include "auth.h"

int generate_vek(unsigned char vek[VEK_SIZE])
{
    return RAND_bytes(vek, VEK_SIZE) == 1;
}

int derive_master_key(
    const char *password,
    const unsigned char salt[SALT_SIZE],
    unsigned char master_key[MASTER_KEY_SIZE])
{
    if (!password || strlen(password) < 12)
        return 0;

    return argon2id_hash_raw(
        3,
        65536,
        1,
        password,
        strlen(password),
        salt,
        SALT_SIZE,
        master_key,
        MASTER_KEY_SIZE
    ) == ARGON2_OK;
}

int wrap_vek(
    const unsigned char vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    unsigned char nonce[NONCE_SIZE],
    unsigned char wrapped_vek[VEK_SIZE],
    unsigned char tag[TAG_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int final_len = 0;
    int ok = 0;

    if (!ctx)
        return 0;

    if (RAND_bytes(nonce, NONCE_SIZE) != 1)
        goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            NONCE_SIZE, NULL) != 1)
        goto cleanup;

    if (EVP_EncryptInit_ex(ctx, NULL, NULL,
                           master_key, nonce) != 1)
        goto cleanup;

    if (EVP_EncryptUpdate(ctx, wrapped_vek, &len,
                          vek, VEK_SIZE) != 1)
        goto cleanup;

    if (EVP_EncryptFinal_ex(ctx, wrapped_vek + len, &final_len) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            TAG_SIZE, tag) != 1)
        goto cleanup;

    ok = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int unwrap_vek(
    const unsigned char wrapped_vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    const unsigned char nonce[NONCE_SIZE],
    const unsigned char tag[TAG_SIZE],
    unsigned char vek[VEK_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int final_len = 0;
    int ok = 0;

    if (!ctx)
        return 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            NONCE_SIZE, NULL) != 1)
        goto cleanup;

    if (EVP_DecryptInit_ex(ctx, NULL, NULL,
                           master_key, nonce) != 1)
        goto cleanup;

    if (EVP_DecryptUpdate(ctx, vek, &len,
                          wrapped_vek, VEK_SIZE) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            TAG_SIZE, (void *)tag) != 1)
        goto cleanup;

    if (EVP_DecryptFinal_ex(ctx, vek + len, &final_len) != 1)
        goto cleanup;

    ok = 1;

cleanup:
    if (!ok)
        OPENSSL_cleanse(vek, VEK_SIZE);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
int derive_recovery_key(
    const char *answers,
    const unsigned char salt[SALT_SIZE],
    unsigned char recovery_key[MASTER_KEY_SIZE])
{
    if (!answers || strlen(answers) < 3)
        return 0;

    return argon2id_hash_raw(
        3,
        65536,
        1,
        answers,
        strlen(answers),
        salt,
        SALT_SIZE,
        recovery_key,
        MASTER_KEY_SIZE
    ) == ARGON2_OK;
}
