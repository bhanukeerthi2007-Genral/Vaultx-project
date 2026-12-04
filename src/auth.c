
#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <argon2.h>
#include "../include/auth.h"

int generate_vek(unsigned char vek[VEK_SIZE]) {
    return RAND_bytes(vek, VEK_SIZE) == 1;
}

int derive_master_key(
    const char *password,
    const unsigned char salt[SALT_SIZE],
    unsigned char master_key[MASTER_KEY_SIZE]
) {
    if (password == NULL || salt == NULL || master_key == NULL)
        return 0;

    if (strlen(password) < 12)
        return 0;

    int result = argon2id_hash_raw(
        3, 65536, 1,
        password, strlen(password),
        salt, SALT_SIZE,
        master_key, MASTER_KEY_SIZE
    );

    if (result != ARGON2_OK) {
        OPENSSL_cleanse(master_key, MASTER_KEY_SIZE);
        return 0;
    }

    return 1;
}

int wrap_vek(
    const unsigned char vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    unsigned char nonce[NONCE_SIZE],
    unsigned char wrapped_vek[VEK_SIZE],
    unsigned char tag[TAG_SIZE]
) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, final_len = 0;
    int result = 0;

    if (!ctx) return 0;

    if (RAND_bytes(nonce, NONCE_SIZE) != 1) goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1) goto cleanup;

    if (EVP_EncryptInit_ex(ctx, NULL, NULL,
                           master_key, nonce) != 1) goto cleanup;

    if (EVP_EncryptUpdate(ctx, wrapped_vek, &len,
                          vek, VEK_SIZE) != 1) goto cleanup;

    if (EVP_EncryptFinal_ex(ctx, wrapped_vek + len,
                            &final_len) != 1) goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            TAG_SIZE, tag) != 1) goto cleanup;

    result = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

int unwrap_vek(
    const unsigned char wrapped_vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    const unsigned char nonce[NONCE_SIZE],
    const unsigned char tag[TAG_SIZE],
    unsigned char vek[VEK_SIZE]
) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char temp[VEK_SIZE] = {0};
    int len = 0, final_len = 0;
    int result = 0;

    memset(vek, 0, VEK_SIZE);

    if (!ctx) return 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1) goto cleanup;

    if (EVP_DecryptInit_ex(ctx, NULL, NULL,
                           master_key, nonce) != 1) goto cleanup;

    if (EVP_DecryptUpdate(ctx, temp, &len,
                          wrapped_vek, VEK_SIZE) != 1) goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            TAG_SIZE, (void *)tag) != 1) goto cleanup;

    if (EVP_DecryptFinal_ex(ctx, temp + len, &final_len) != 1)
        goto cleanup;

    memcpy(vek, temp, VEK_SIZE);
    result = 1;

cleanup:
    OPENSSL_cleanse(temp, sizeof(temp));
    EVP_CIPHER_CTX_free(ctx);
    return result;
}
