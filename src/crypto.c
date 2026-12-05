
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include "../include/crypto.h"

#define KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16
#define BUFFER_SIZE 4096

int encrypt_file(const char *input_file,
                 const char *output_file,
                 const unsigned char *key)
{
    FILE *in = fopen(input_file, "rb");
    FILE *out = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    unsigned char nonce[NONCE_SIZE];
    unsigned char in_buf[BUFFER_SIZE];
    unsigned char out_buf[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];

    int out_len;
    int final_len;
    int success = 0;

    if (!in)
        return 0;

   out = fopen(output_file, "wbx");
    if (!out)
        goto cleanup;

    if (RAND_bytes(nonce, sizeof(nonce)) != 1)
        goto cleanup;

    /* Store the random nonce at the start of the file. */
    if (fwrite(nonce, 1, sizeof(nonce), out) != sizeof(nonce))
        goto cleanup;

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1)
        goto cleanup;

    size_t bytes_read;

    while ((bytes_read = fread(in_buf, 1, sizeof(in_buf), in)) > 0)
    {
        if (EVP_EncryptUpdate(ctx, out_buf, &out_len,
                              in_buf, (int)bytes_read) != 1)
            goto cleanup;

        if (fwrite(out_buf, 1, out_len, out) != (size_t)out_len)
            goto cleanup;
    }

    if (ferror(in))
        goto cleanup;

    if (EVP_EncryptFinal_ex(ctx, out_buf, &final_len) != 1)
        goto cleanup;

    if (fwrite(out_buf, 1, final_len, out) != (size_t)final_len)
        goto cleanup;

    unsigned char tag[TAG_SIZE];

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            TAG_SIZE, tag) != 1)
        goto cleanup;

    if (fwrite(tag, 1, TAG_SIZE, out) != TAG_SIZE)
        goto cleanup;

    if (fflush(out) != 0)
        goto cleanup;

    success = 1;

cleanup:
    if (ctx)
        EVP_CIPHER_CTX_free(ctx);

    if (in)
        fclose(in);

    if (out)
    {
        fclose(out);

        if (!success)
            remove(output_file);
    }

    OPENSSL_cleanse(in_buf, sizeof(in_buf));
    OPENSSL_cleanse(out_buf, sizeof(out_buf));

    return success;
}


int decrypt_file(const char *input_file,
                 const char *output_file,
                 const unsigned char *key)
{
    FILE *in = fopen(input_file, "rb");
    FILE *out = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    char temp_file[1024];
    unsigned char nonce[NONCE_SIZE];
    unsigned char tag[TAG_SIZE];
    unsigned char in_buf[BUFFER_SIZE];
    unsigned char out_buf[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];

    int out_len, final_len;
    int success = 0;
    int temp_created = 0;

    if (!in)
        return 0;

    int name_len = snprintf(temp_file, sizeof(temp_file),
                            "%s.tmp", output_file);

    if (name_len < 0 || (size_t)name_len >= sizeof(temp_file))
        goto cleanup;

    /* Create a new temporary file without overwriting an existing one. */
    out = fopen(temp_file, "wbx");
    if (!out)
        goto cleanup;

    temp_created = 1;

    if (fread(nonce, 1, NONCE_SIZE, in) != NONCE_SIZE)
        goto cleanup;

    if (fseek(in, 0, SEEK_END) != 0)
        goto cleanup;

    long file_size = ftell(in);

    if (file_size < NONCE_SIZE + TAG_SIZE)
        goto cleanup;

    long ciphertext_size = file_size - NONCE_SIZE - TAG_SIZE;

    if (fseek(in, NONCE_SIZE, SEEK_SET) != 0)
        goto cleanup;

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        goto cleanup;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(),
                           NULL, key, nonce) != 1)
        goto cleanup;

    while (ciphertext_size > 0)
    {
        size_t to_read = ciphertext_size > BUFFER_SIZE
                       ? BUFFER_SIZE : (size_t)ciphertext_size;

        size_t bytes_read = fread(in_buf, 1, to_read, in);

        if (bytes_read != to_read)
            goto cleanup;

        if (EVP_DecryptUpdate(ctx, out_buf, &out_len,
                              in_buf, (int)bytes_read) != 1)
            goto cleanup;

        if (fwrite(out_buf, 1, out_len, out) != (size_t)out_len)
            goto cleanup;

        ciphertext_size -= (long)bytes_read;
    }

    if (fread(tag, 1, TAG_SIZE, in) != TAG_SIZE)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            TAG_SIZE, tag) != 1)
        goto cleanup;

    /* Authentication happens here. */
    if (EVP_DecryptFinal_ex(ctx, out_buf, &final_len) != 1)
        goto cleanup;

    if (fwrite(out_buf, 1, final_len, out) != (size_t)final_len)
        goto cleanup;

    if (fflush(out) != 0)
        goto cleanup;

    success = 1;

cleanup:
    if (ctx)
        EVP_CIPHER_CTX_free(ctx);

    if (in)
        fclose(in);

    if (out && fclose(out) != 0)
        success = 0;

if (success)
{
    FILE *check = fopen(output_file, "rb");

    if (check != NULL)
    {
        fclose(check);
        success = 0;
    }
    else if (rename(temp_file, output_file) != 0)
    {
        success = 0;
    }
}
    if (!success && temp_created)
        remove(temp_file);

    OPENSSL_cleanse(in_buf, sizeof(in_buf));
    OPENSSL_cleanse(out_buf, sizeof(out_buf));

    return success;
}
