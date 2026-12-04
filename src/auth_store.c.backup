
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include "../include/auth_store.h"

static const unsigned char MAGIC[8] = {
    'V', 'A', 'U', 'L', 'T', 'X', '0', '1'
};

int create_vault(const char *filename, const char *password)
{
    unsigned char salt[SALT_SIZE];
    unsigned char master_key[MASTER_KEY_SIZE] = {0};
    unsigned char vek[VEK_SIZE] = {0};
    unsigned char nonce[NONCE_SIZE];
    unsigned char wrapped_vek[VEK_SIZE];
    unsigned char tag[TAG_SIZE];

    FILE *file = NULL;
    int success = 0;
    int created_file = 0;
    uint32_t version = 1;

    if (!filename || !password || strlen(password) < 12)
        return 0;

    if (RAND_bytes(salt, SALT_SIZE) != 1)
        goto cleanup;

    if (!generate_vek(vek))
        goto cleanup;

    if (!derive_master_key(password, salt, master_key))
        goto cleanup;

    if (!wrap_vek(vek, master_key, nonce, wrapped_vek, tag))
        goto cleanup;

    file = fopen(filename, "wbx");

    if (!file)
        goto cleanup;

    created_file = 1;

    if (fwrite(MAGIC, 1, 8, file) != 8) goto cleanup;
    if (fwrite(&version, sizeof(version), 1, file) != 1) goto cleanup;
    if (fwrite(salt, 1, SALT_SIZE, file) != SALT_SIZE) goto cleanup;
    if (fwrite(nonce, 1, NONCE_SIZE, file) != NONCE_SIZE) goto cleanup;
    if (fwrite(wrapped_vek, 1, VEK_SIZE, file) != VEK_SIZE) goto cleanup;
    if (fwrite(tag, 1, TAG_SIZE, file) != TAG_SIZE) goto cleanup;

    if (fclose(file) != 0) {
        file = NULL;
        goto cleanup;
    }

    file = NULL;
    success = 1;

cleanup:

    if (file)
        fclose(file);

    if (!success && created_file)
        remove(filename);

    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(salt, sizeof(salt));

    return success;
}

int unlock_vault(
    const char *filename,
    const char *password,
    unsigned char vek[VEK_SIZE]
)
{
    unsigned char magic[8];
    unsigned char salt[SALT_SIZE];
    unsigned char master_key[MASTER_KEY_SIZE] = {0};
    unsigned char nonce[NONCE_SIZE];
    unsigned char wrapped_vek[VEK_SIZE];
    unsigned char tag[TAG_SIZE];

    uint32_t version = 0;
    FILE *file = NULL;
    int success = 0;

    if (!filename || !password || !vek)
        return 0;

    memset(vek, 0, VEK_SIZE);

    file = fopen(filename, "rb");

    if (!file)
        goto cleanup;

    if (fread(magic, 1, 8, file) != 8) goto cleanup;
    if (memcmp(magic, MAGIC, 8) != 0) goto cleanup;

    if (fread(&version, sizeof(version), 1, file) != 1) goto cleanup;
    if (version != 1) goto cleanup;

    if (fread(salt, 1, SALT_SIZE, file) != SALT_SIZE) goto cleanup;
    if (fread(nonce, 1, NONCE_SIZE, file) != NONCE_SIZE) goto cleanup;
    if (fread(wrapped_vek, 1, VEK_SIZE, file) != VEK_SIZE) goto cleanup;
    if (fread(tag, 1, TAG_SIZE, file) != TAG_SIZE) goto cleanup;

    if (fgetc(file) != EOF) goto cleanup;

    if (!derive_master_key(password, salt, master_key))
        goto cleanup;

    if (!unwrap_vek(wrapped_vek, master_key, nonce, tag, vek))
        goto cleanup;

    success = 1;

cleanup:

    if (file)
        fclose(file);

    if (!success)
        OPENSSL_cleanse(vek, VEK_SIZE);

    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(salt, sizeof(salt));

    return success;
}
