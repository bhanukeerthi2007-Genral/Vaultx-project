
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "auth_store.h"

static const unsigned char MAGIC[8] = {
    'V', 'A', 'U', 'L', 'T', 'X', '0', '1'
};

#define VAULT_VERSION_1 1
#define VAULT_VERSION_2 2
#define VAULT_VERSION_3 3

#define QUESTION_OPTIONS 6
#define ANSWER_BUFFER 1024

typedef struct
{
    uint32_t version;

    unsigned char master_salt[SALT_SIZE];
    unsigned char master_nonce[NONCE_SIZE];
    unsigned char master_wrapped[VEK_SIZE];
    unsigned char master_tag[TAG_SIZE];

    uint32_t question_ids[SECURITY_QUESTION_COUNT];

    unsigned char recovery_salt[SALT_SIZE];
    unsigned char recovery_nonce[NONCE_SIZE];
    unsigned char recovery_wrapped[VEK_SIZE];
    unsigned char recovery_tag[TAG_SIZE];

} VaultData;


/* Read and validate a vault file. */
static int load_vault(const char *filename, VaultData *vault)
{
    FILE *file = fopen(filename, "rb");

    if (!file)
        return 0;

    unsigned char magic[8];
    int ok = 1;

    memset(vault, 0, sizeof(*vault));

    if (fread(magic, 1, 8, file) != 8 ||
        memcmp(magic, MAGIC, 8) != 0)
        ok = 0;

    if (ok && fread(&vault->version, sizeof(uint32_t), 1, file) != 1)
        ok = 0;

    if (ok && vault->version != VAULT_VERSION_1 &&
        vault->version != VAULT_VERSION_2 &&
        vault->version != VAULT_VERSION_3)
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

    if (ok && vault->version == VAULT_VERSION_3)
    {
        if (fread(vault->question_ids, sizeof(uint32_t),
                  SECURITY_QUESTION_COUNT, file) != SECURITY_QUESTION_COUNT ||
            fread(vault->recovery_salt, 1, SALT_SIZE, file) != SALT_SIZE ||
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


/* Write a new vault file without overwriting an existing file. */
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

    if (ok && vault->version == VAULT_VERSION_3)
    {
        if (fwrite(vault->question_ids, sizeof(uint32_t),
                   SECURITY_QUESTION_COUNT, file) != SECURITY_QUESTION_COUNT ||
            fwrite(vault->recovery_salt, 1, SALT_SIZE, file) != SALT_SIZE ||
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


/* Replace the vault while preserving a numbered backup. */
static int replace_vault(
    const char *filename,
    const VaultData *vault)
{
    char temp_name[4096];
    char backup_name[4096];

    int backup_found = 0;

    if (snprintf(temp_name, sizeof(temp_name),
                 "%s.tmp", filename) >= (int)sizeof(temp_name))
        return 0;

    if (snprintf(backup_name, sizeof(backup_name),
                 "%s.bak", filename) >= (int)sizeof(backup_name))
        return 0;

    /* Do not overwrite an existing temporary file. */
    FILE *check = fopen(temp_name, "rb");

    if (check)
    {
        fclose(check);
        return 0;
    }

    if (!save_vault(temp_name, vault))
        return 0;

    /* Find an unused backup filename. */
    for (int i = 1; i <= 1000; i++)
    {
        if (snprintf(backup_name, sizeof(backup_name),
                     "%s.bak%d", filename, i) >= (int)sizeof(backup_name))
        {
            remove(temp_name);
            return 0;
        }

        check = fopen(backup_name, "rb");

        if (!check)
        {
            backup_found = 1;
            break;
        }

        fclose(check);
    }

    if (!backup_found)
    {
        remove(temp_name);
        return 0;
    }

    /* Move original vault to backup. */
    if (rename(filename, backup_name) != 0)
    {
        remove(temp_name);
        return 0;
    }

    /* Install the updated vault. */
    if (rename(temp_name, filename) != 0)
    {
        rename(backup_name, filename);
        remove(temp_name);
        return 0;
    }

    return 1;
}


/* Validate three different question IDs. */
static int valid_question_ids(
    const int question_ids[SECURITY_QUESTION_COUNT])
{
    if (!question_ids)
        return 0;

    for (int i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        if (question_ids[i] < 1 ||
            question_ids[i] > QUESTION_OPTIONS)
            return 0;

        for (int j = i + 1; j < SECURITY_QUESTION_COUNT; j++)
        {
            if (question_ids[i] == question_ids[j])
                return 0;
        }
    }

    return 1;
}


/* Combine question IDs and normalized answers. */
static int build_answer_string(
    const int question_ids[SECURITY_QUESTION_COUNT],
    const char *answers[SECURITY_QUESTION_COUNT],
    char output[ANSWER_BUFFER])
{
    if (!valid_question_ids(question_ids) || !answers)
        return 0;

    size_t position = 0;
    output[0] = '\0';

    for (int i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        if (!answers[i])
            return 0;

        size_t length = strlen(answers[i]);

        if (length == 0 || length > 200)
            return 0;

        char normalized[201];

        size_t start = 0;
        while (start < length &&
               isspace((unsigned char)answers[i][start]))
            start++;

        while (length > start &&
               isspace((unsigned char)answers[i][length - 1]))
            length--;

        size_t answer_length = length - start;

        if (answer_length < 2)
            return 0;

        if (position + answer_length + 16 >= ANSWER_BUFFER)
            return 0;

        int written = snprintf(
            output + position,
            ANSWER_BUFFER - position,
            "Q%d:",
            question_ids[i]
        );

        if (written < 0)
            return 0;

        position += (size_t)written;

        for (size_t j = 0; j < answer_length; j++)
        {
            normalized[j] = (char)tolower(
                (unsigned char)answers[i][start + j]
            );
        }

        memcpy(output + position, normalized, answer_length);
        position += answer_length;

        output[position++] = '|';
        output[position] = '\0';

        OPENSSL_cleanse(normalized, sizeof(normalized));
    }

    return 1;
}


/* Create a new Version 1 vault. */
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


/* Unlock using the master password. Version 2 also supports old recovery passwords. */
int unlock_vault(
    const char *filename,
    const char *password,
    unsigned char vek[VEK_SIZE])
{
    VaultData vault = {0};
    unsigned char master_key[MASTER_KEY_SIZE] = {0};

    int ok = 0;

    if (!password || !vek)
        return 0;

    memset(vek, 0, VEK_SIZE);

    if (!load_vault(filename, &vault))
        goto cleanup;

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

    /* Legacy Version 2 recovery-password support. */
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


/* Check whether security questions are configured. */
int vault_has_security_questions(const char *filename)
{
    VaultData vault = {0};

    int ok = load_vault(filename, &vault);

    if (ok)
        ok = (vault.version == VAULT_VERSION_3);

    OPENSSL_cleanse(&vault, sizeof(vault));

    return ok;
}
int get_security_question_ids(
    const char *filename,
    int question_ids[SECURITY_QUESTION_COUNT])
{
    VaultData vault = {0};

    if (!question_ids)
        return 0;

    if (!load_vault(filename, &vault))
        return 0;

    if (vault.version != VAULT_VERSION_3)
    {
        OPENSSL_cleanse(&vault, sizeof(vault));
        return 0;
    }

    for (int i = 0; i < SECURITY_QUESTION_COUNT; i++)
        question_ids[i] = (int)vault.question_ids[i];

    OPENSSL_cleanse(&vault, sizeof(vault));

    return 1;
}


/* Add security questions to an existing vault. */
int setup_security_questions(
    const char *filename,
    const char *master_password,
    const int question_ids[SECURITY_QUESTION_COUNT],
    const char *answers[SECURITY_QUESTION_COUNT])
{
    VaultData vault = {0};

    unsigned char vek[VEK_SIZE] = {0};
    unsigned char master_key[MASTER_KEY_SIZE] = {0};

    unsigned char recovery_key[MASTER_KEY_SIZE] = {0};

    char answer_string[ANSWER_BUFFER] = {0};

    int ok = 0;

    if (!master_password)
        goto cleanup;

    if (!valid_question_ids(question_ids))
        goto cleanup;

    if (!build_answer_string(question_ids, answers, answer_string))
        goto cleanup;

    if (!load_vault(filename, &vault))
        goto cleanup;

    if (vault.version == VAULT_VERSION_3)
        goto cleanup;

    /* Verify master password and retrieve existing VEK. */
    if (!derive_master_key(master_password, vault.master_salt, master_key))
        goto cleanup;

    if (!unwrap_vek(vault.master_wrapped, master_key,
                    vault.master_nonce, vault.master_tag, vek))
        goto cleanup;

    /* Prepare the security-question recovery slot. */
    if (!RAND_bytes(vault.recovery_salt, SALT_SIZE))
        goto cleanup;

    if (!derive_recovery_key(answer_string,
                             vault.recovery_salt, recovery_key))
        goto cleanup;

    if (!wrap_vek(vek, recovery_key,
                  vault.recovery_nonce,
                  vault.recovery_wrapped,
                  vault.recovery_tag))
        goto cleanup;

    for (int i = 0; i < SECURITY_QUESTION_COUNT; i++)
        vault.question_ids[i] = (uint32_t)question_ids[i];

    vault.version = VAULT_VERSION_3;

    ok = replace_vault(filename, &vault);

cleanup:
    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(recovery_key, sizeof(recovery_key));
    OPENSSL_cleanse(answer_string, sizeof(answer_string));
    OPENSSL_cleanse(&vault, sizeof(vault));

    return ok;
}


/* Change the master password without changing the VEK. */
int reset_master_password(
    const char *filename,
    const char *current_password,
    const char *new_password)
{
    VaultData vault = {0};

    unsigned char vek[VEK_SIZE] = {0};
    unsigned char new_master_key[MASTER_KEY_SIZE] = {0};

    int ok = 0;

    if (!current_password || !new_password)
        goto cleanup;

    if (!load_vault(filename, &vault))
        goto cleanup;

    if (!derive_master_key(current_password,
                           vault.master_salt, new_master_key))
        goto cleanup;

    if (!unwrap_vek(vault.master_wrapped, new_master_key,
                    vault.master_nonce, vault.master_tag, vek))
        goto cleanup;

    /* Generate a fresh master-password salt. */
    if (!RAND_bytes(vault.master_salt, SALT_SIZE))
        goto cleanup;

    if (!derive_master_key(new_password,
                           vault.master_salt, new_master_key))
        goto cleanup;

    /* Wrap the SAME VEK using the new master key. */
    if (!wrap_vek(vek, new_master_key,
                  vault.master_nonce,
                  vault.master_wrapped,
                  vault.master_tag))
        goto cleanup;

    ok = replace_vault(filename, &vault);

cleanup:
    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(new_master_key, sizeof(new_master_key));
    OPENSSL_cleanse(&vault, sizeof(vault));

    return ok;
}


/* Recover using all three security answers and set a new master password. */
int recover_with_security_questions(
    const char *filename,
    const int question_ids[SECURITY_QUESTION_COUNT],
    const char *answers[SECURITY_QUESTION_COUNT],
    const char *new_master_password)
{
    VaultData vault = {0};

    unsigned char vek[VEK_SIZE] = {0};
    unsigned char recovery_key[MASTER_KEY_SIZE] = {0};
    unsigned char new_master_key[MASTER_KEY_SIZE] = {0};

    char answer_string[ANSWER_BUFFER] = {0};

    int ok = 0;

    if (!new_master_password)
        goto cleanup;

    if (!valid_question_ids(question_ids))
        goto cleanup;

    if (!build_answer_string(question_ids, answers, answer_string))
        goto cleanup;

    if (!load_vault(filename, &vault))
        goto cleanup;

    if (vault.version != VAULT_VERSION_3)
        goto cleanup;

    /* Confirm the selected questions match the stored questions. */
    for (int i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        if (vault.question_ids[i] != (uint32_t)question_ids[i])
            goto cleanup;
    }

    if (!derive_recovery_key(answer_string,
                             vault.recovery_salt, recovery_key))
        goto cleanup;

    if (!unwrap_vek(vault.recovery_wrapped, recovery_key,
                    vault.recovery_nonce, vault.recovery_tag, vek))
        goto cleanup;

    /* Create a new master-password slot around the SAME VEK. */
    if (!RAND_bytes(vault.master_salt, SALT_SIZE))
        goto cleanup;

    if (!derive_master_key(new_master_password,
                           vault.master_salt, new_master_key))
        goto cleanup;

    if (!wrap_vek(vek, new_master_key,
                  vault.master_nonce,
                  vault.master_wrapped,
                  vault.master_tag))
        goto cleanup;

    ok = replace_vault(filename, &vault);

cleanup:
    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(recovery_key, sizeof(recovery_key));
    OPENSSL_cleanse(new_master_key, sizeof(new_master_key));
    OPENSSL_cleanse(answer_string, sizeof(answer_string));
    OPENSSL_cleanse(&vault, sizeof(vault));

    return ok;
}
