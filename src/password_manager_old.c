
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "password_manager.h"

#define DB_FILE "data/passwords.vaultx"
#define TEMP_FILE "data/passwords.tmp"
#define MAX_DATA 65536
#define KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16

static int encrypt_data(const unsigned char *plain, int length,
                        const unsigned char *vek)
{
    unsigned char nonce[NONCE_SIZE], tag[TAG_SIZE];
    unsigned char cipher[MAX_DATA + 16];
    int out = 0, total = 0;

    if (length < 0 || length > MAX_DATA) return 0;
    if (RAND_bytes(nonce, NONCE_SIZE) != 1) return 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;

    int ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, vek, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, cipher, &out, plain, length) == 1;

    total = out;

    if (ok)
        ok = EVP_EncryptFinal_ex(ctx, cipher + total, &out) == 1;

    total += out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag) == 1;

    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        OPENSSL_cleanse(cipher, sizeof(cipher));
        return 0;
    }

    FILE *f = fopen(TEMP_FILE, "wbx");
    if (!f) {
        OPENSSL_cleanse(cipher, sizeof(cipher));
        return 0;
    }

    ok = fwrite(nonce, 1, NONCE_SIZE, f) == NONCE_SIZE &&
         fwrite(cipher, 1, total, f) == (size_t)total &&
         fwrite(tag, 1, TAG_SIZE, f) == TAG_SIZE &&
         fclose(f) == 0;

    if (!ok) {
        remove(TEMP_FILE);
    } else if (rename(TEMP_FILE, DB_FILE) != 0) {
        remove(TEMP_FILE);
        ok = 0;
    }

    OPENSSL_cleanse(cipher, sizeof(cipher));
    OPENSSL_cleanse(tag, sizeof(tag));
    return ok;
}

static int decrypt_data(unsigned char *plain, int *length,
                        const unsigned char *vek)
{
    unsigned char nonce[NONCE_SIZE], tag[TAG_SIZE];
    unsigned char cipher[MAX_DATA + 16];

    FILE *f = fopen(DB_FILE, "rb");
    if (!f) return 0;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }

    long size = ftell(f);
    if (size < NONCE_SIZE + TAG_SIZE || size > MAX_DATA + NONCE_SIZE + TAG_SIZE) {
        fclose(f);
        return 0;
    }

    rewind(f);

    size_t cipher_len = (size_t)size - NONCE_SIZE - TAG_SIZE;

    int ok = fread(nonce, 1, NONCE_SIZE, f) == NONCE_SIZE &&
             fread(cipher, 1, cipher_len, f) == cipher_len &&
             fread(tag, 1, TAG_SIZE, f) == TAG_SIZE;

    fclose(f);
    if (!ok) return 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;

    int out = 0, total = 0;

    ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, NULL) == 1 &&
         EVP_DecryptInit_ex(ctx, NULL, NULL, vek, nonce) == 1 &&
         EVP_DecryptUpdate(ctx, plain, &out, cipher, (int)cipher_len) == 1;

    total = out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag) == 1;

    if (ok)
        ok = EVP_DecryptFinal_ex(ctx, plain + total, &out) == 1;

    total += out;
    EVP_CIPHER_CTX_free(ctx);

    OPENSSL_cleanse(cipher, sizeof(cipher));
    OPENSSL_cleanse(tag, sizeof(tag));

    if (!ok) {
        OPENSSL_cleanse(plain, MAX_DATA);
        return 0;
    }

    *length = total;
    return 1;
}

int password_manager_menu(const unsigned char *vek)
{
    unsigned char data[MAX_DATA] = {0};
    char site[128], username[128], password[128];
    int length = 0, choice;

    for (;;) {
        printf("\n===== VAULTX PASSWORD MANAGER =====\n");
        printf("1. Add password\n");
        printf("2. View saved passwords\n");
        printf("3. Delete all saved passwords\n");
        printf("4. Back\n");
        printf("Choice: ");

        if (scanf("%d", &choice) != 1) {
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) {}
            printf("Invalid input.\n");
            continue;
        }

        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}

        if (choice == 4) break;

        if (choice == 1) {
            length = 0;
            memset(data, 0, sizeof(data));

            if (fopen(DB_FILE, "rb")) {
                FILE *check = fopen(DB_FILE, "rb");
                if (check) {
                    fclose(check);
                    if (!decrypt_data(data, &length, vek)) {
                        printf("Could not unlock password database.\n");
                        continue;
                    }
                }
            }

            printf("Website/app: ");
            if (!fgets(site, sizeof(site), stdin)) continue;
            site[strcspn(site, "\r\n")] = 0;

            printf("Username/email: ");
            if (!fgets(username, sizeof(username), stdin)) continue;
            username[strcspn(username, "\r\n")] = 0;

            printf("Password: ");
            if (!fgets(password, sizeof(password), stdin)) continue;
            password[strcspn(password, "\r\n")] = 0;

            if (!site[0] || !username[0] || !password[0]) {
                printf("Fields cannot be empty.\n");
                OPENSSL_cleanse(password, sizeof(password));
                continue;
            }

            int added = snprintf((char *)data + length, MAX_DATA - length,
                                 "%s|%s|%s\n", site, username, password);

            OPENSSL_cleanse(password, sizeof(password));

            if (added < 0 || added >= MAX_DATA - length ||
                !encrypt_data(data, length + added, vek)) {
                printf("Could not save password.\n");
            } else {
                printf("Password saved in encrypted storage.\n");
            }
        }
        else if (choice == 2) {
            if (!decrypt_data(data, &length, vek)) {
                printf("No saved passwords found, or database could not be unlocked.\n");
                continue;
            }

            printf("\nSaved entries:\n");
            printf("%.*s", length, data);
        }
        else if (choice == 3) {
            printf("Delete ALL saved passwords? Type YES: ");
            char confirm[16];
            if (fgets(confirm, sizeof(confirm), stdin) &&
                strcmp(confirm, "YES\n") == 0) {
                if (remove(DB_FILE) == 0)
                    printf("Password database deleted.\n");
                else
                    printf("No database found or deletion failed.\n");
            } else {
                printf("Cancelled.\n");
            }
        }
        else {
            printf("Invalid choice.\n");
        }

        OPENSSL_cleanse(data, sizeof(data));
    }

    OPENSSL_cleanse(data, sizeof(data));
    return 1;
}
