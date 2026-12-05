
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include "auth_store.h"

static const unsigned char MAGIC[8] = {
    'V', 'A', 'U', 'L', 'T', 'X', '0', '1'
};

#define VAULT_VERSION_1 1
#define VAULT_VERSION_2 2

typedef struct
{
    uint32_t version;

    unsigned char master_salt[SALT_SIZE];
    unsigned char master_nonce[NONCE_SIZE];
    unsigned char master_wrapped[VEK_SIZE];
    unsigned char master_tag[TAG_SIZE];

    unsigned char recovery_salt[SALT_SIZE];
    unsigned char recovery_nonce[NONCE_SIZE];
    unsigned char recovery_wrapped[VEK_SIZE];
    unsigned char recovery_tag[TAG_SIZE];

} VaultData;

static int load_vault(const char *filename, VaultData *vault)
{
    FILE *file = fopen(filename, "rb");
    if (!file)
        return 0;

    unsigned char magic[8];
    int ok = 1;

    if (fread(magic, 1, 8, file) != 8 ||
        memcmp(magic, MAGIC, 8) != 0)
        ok = 0;

    if (ok && fread(&vault->version, sizeof(uint32_t), 1, file) != 1)
        ok = 0;

    if (ok && vault->version != VAULT_VERSION_1 &&
        vault->version != VAULT_VERSION_2)
        ok = 0;

    if (ok && fread(vault->master_salt, 1, SALT_SIZE, file) != SALT_SIZE)
        ok = 0;

    if (ok && fread(vault->master_nonce, 1, NONCE_SIZE, file) != NONCE_SIZE)
        ok = 0;

    if (ok && fread(vault->master_wrapped, 1, VEK_SIZE, file) != VEK_SIZE)
        ok = 0;

    if (ok && fread(vault->master_tag, 1, TAG_SIZE, file) != TAG_SIZE)
        ok = 0;

    if (ok && vault->version == VAULT_VERSION_2)
    {
        if (fread(vault->recovery_salt, 1, SALT_SIZE, file) != SALT_SIZE ||
            fread(vault->recovery_nonce, 1, NONCE_SIZE, file) != NONCE_SIZE ||
            fread(vault->recovery_wrapped, 1, VEK_SIZE, file) != VEK_SIZE ||
            fread(vault->recovery_tag, 1, TAG_SIZE, file) != TAG_SIZE)
            ok = 0;
    }

    if (ok && fgetc(file) != EOF)
        ok = 0;

    if (fclose(file) != 0)
        ok = 0;

    return ok;
}

static int save_vault(const char *filename, const VaultData *vault)
{
    FILE *file = fopen(filename, "wbx");
    if (!file)
        return 0;

    int ok = 1;

    if (fwrite(MAGIC, 1, 8, file) != 8)
        ok = 0;

    if (ok && fwrite(&vault->version, sizeof(uint32_t), 1, file) != 1)
        ok = 0;

    if (ok && fwrite(vault->master_salt, 1, SALT_SIZE, file) != SALT_SIZE)
        ok = 0;

    if (ok && fwrite(vault->master_nonce, 1, NONCE_SIZE, file) != NONCE_SIZE)
        ok = 0;

    if (ok && fwrite(vault->master_wrapped, 1, VEK_SIZE, file) != VEK_SIZE)
        ok = 0;

    if (ok && fwrite(vault->master_tag, 1, TAG_SIZE, file) != TAG_SIZE)
        ok = 0;

    if (ok && vault->version == VAULT_VERSION_2)
    {
        if (fwrite(vault->recovery_salt, 1, SALT_SIZE, file) != SALT_SIZE ||
            fwrite(vault->recovery_nonce, 1, NONCE_SIZE, file) != NONCE_SIZE ||
            fwrite(vault->recovery_wrapped, 1, VEK_SIZE, file) != VEK_SIZE ||
            fwrite(vault->recovery_tag, 1, TAG_SIZE, file) != TAG_SIZE)
            ok = 0;
    }

    if (fclose(file) != 0)
        ok = 0;

    if (!ok)
        remove(filename);

    return ok;
}

int create_vault(const char *filename, const char *password)
{
    VaultData vault = {0};
    unsigned char vek[VEK_SIZE] = {0};
    unsigned char master_key[MASTER_KEY_SIZE] = {0};

    int ok = 0;
    vault.version = VAULT_VERSION_1;

    if (!RAND_bytes(vault.master_salt, SALT_SIZE))
        goto cleanup;

    if (!generate_vek(vek))
        goto cleanup;

    if (!derive_master_key(password, vault.master_salt, master_key))
        goto cleanup;

    if (!wrap_vek(vek, master_key,
                  vault.master_nonce,
                  vault.master_wrapped,
                  vault.master_tag))
        goto cleanup;

    ok = save_vault(filename, &vault);

cleanup:
    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(&vault, sizeof(vault));
    return ok;
}

int unlock_vault(const char *filename, const char *password,
                 unsigned char vek[VEK_SIZE])
{
    VaultData vault = {0};
    unsigned char master_key[MASTER_KEY_SIZE] = {0};
    int ok = 0;

    memset(vek, 0, VEK_SIZE);

    if (!load_vault(filename, &vault))
        goto cleanup;

    /* Try master password first. */
    if (derive_master_key(password, vault.master_salt, master_key))
    {
        if (unwrap_vek(vault.master_wrapped, master_key,
                       vault.master_nonce, vault.master_tag, vek))
        {
            ok = 1;
            goto cleanup;
        }
    }

    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(vek, VEK_SIZE);

    /* Try recovery password for version 2 vaults. */
    if (vault.version == VAULT_VERSION_2)
    {
        if (derive_master_key(password, vault.recovery_salt, master_key))
        {
            if (unwrap_vek(vault.recovery_wrapped, master_key,
                           vault.recovery_nonce, vault.recovery_tag, vek))
                ok = 1;
        }
    }

cleanup:
    if (!ok)
        OPENSSL_cleanse(vek, VEK_SIZE);

    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(&vault, sizeof(vault));
    return ok;
}

int vault_has_recovery(const char *filename)
{
    VaultData vault = {0};
    int ok = load_vault(filename, &vault);

    if (ok)
        ok = (vault.version == VAULT_VERSION_2);

    OPENSSL_cleanse(&vault, sizeof(vault));
    return ok;
}

int add_recovery_password(const char *filename,
                          const char *master_password,
                          const char *recovery_password)
{
    VaultData vault = {0};
    unsigned char vek[VEK_SIZE] = {0};
    unsigned char master_key[MASTER_KEY_SIZE] = {0};

    char temp_name[4096] = {0};
    char old_name[4096] = {0};

    int ok = 0;
    int original_moved = 0;

    if (!master_password || !recovery_password)
        goto cleanup;

    if (strcmp(master_password, recovery_password) == 0)
        goto cleanup;

    if (!load_vault(filename, &vault))
        goto cleanup;

    if (vault.version != VAULT_VERSION_1)
        goto cleanup;

    /* Verify master password and retrieve the existing VEK. */
    if (!derive_master_key(master_password, vault.master_salt, master_key))
        goto cleanup;

    if (!unwrap_vek(vault.master_wrapped, master_key,
                    vault.master_nonce, vault.master_tag, vek))
        goto cleanup;

    /* Prepare recovery password slot. */
    if (!RAND_bytes(vault.recovery_salt, SALT_SIZE))
        goto cleanup;

    if (!derive_master_key(recovery_password,
                           vault.recovery_salt, master_key))
        goto cleanup;

    if (!wrap_vek(vek, master_key,
                  vault.recovery_nonce,
                  vault.recovery_wrapped,
                  vault.recovery_tag))
        goto cleanup;

    vault.version = VAULT_VERSION_2;

    if (snprintf(temp_name, sizeof(temp_name), "%s.tmp", filename)
        >= (int)sizeof(temp_name))
        goto cleanup;

    if (snprintf(old_name, sizeof(old_name), "%s.recovery_old", filename)
        >= (int)sizeof(old_name))
        goto cleanup;

    /* Never overwrite an existing upgrade backup. */
    FILE *check = fopen(old_name, "rb");
    if (check)
    {
        fclose(check);
        goto cleanup;
    }

    /* Write new vault separately. */
    if (!save_vault(temp_name, &vault))
        goto cleanup;

    /* Move original aside before installing new vault. */
    if (rename(filename, old_name) != 0)
    {
        remove(temp_name);
        goto cleanup;
    }

    original_moved = 1;

    if (rename(temp_name, filename) != 0)
    {
        rename(old_name, filename);
        original_moved = 0;
        remove(temp_name);
        goto cleanup;
    }

    ok = 1;

cleanup:
    if (!ok && !original_moved && temp_name[0] != '\0')
        remove(temp_name);

    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(&vault, sizeof(vault));

    return ok;
}
