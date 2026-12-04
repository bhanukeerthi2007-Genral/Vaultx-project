
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "password_manager.h"

#define DB_FILE "data/passwords.vaultx"
#define TEMP_FILE "data/passwords.tmp"
#define MAX_DATA 65536
#define MAX_ENTRIES 100
#define FIELD_SIZE 128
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
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            NONCE_SIZE, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, vek, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, cipher, &out, plain, length) == 1;

    total = out;

    if (ok)
        ok = EVP_EncryptFinal_ex(ctx, cipher + total, &out) == 1;

    total += out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                 TAG_SIZE, tag) == 1;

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
         fwrite(tag, 1, TAG_SIZE, f) == TAG_SIZE;

    if (fclose(f) != 0) ok = 0;

    if (!ok) {
        remove(TEMP_FILE);
    } else if (!MoveFileExA(TEMP_FILE, DB_FILE,
                            MOVEFILE_REPLACE_EXISTING |
                            MOVEFILE_WRITE_THROUGH)) {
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

    if (size < NONCE_SIZE + TAG_SIZE ||
        size > MAX_DATA + NONCE_SIZE + TAG_SIZE) {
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

    ok =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            NONCE_SIZE, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, vek, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, plain, &out, cipher,
                          (int)cipher_len) == 1;

    total = out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                                 TAG_SIZE, tag) == 1;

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

static int load_entries(unsigned char *data, int *length,
                        const unsigned char *vek)
{
    FILE *f = fopen(DB_FILE, "rb");

    if (!f) {
        *length = 0;
        return 1;
    }

    fclose(f);
    return decrypt_data(data, length, vek);
}

static int valid_field(const char *s)
{
    if (!s[0]) return 0;

    for (int i = 0; s[i]; i++) {
        if (s[i] == '|' || s[i] == '\n' || s[i] == '\r')
            return 0;
    }

    return 1;
}

static int get_entries(unsigned char *data, int length,
                       char entries[MAX_ENTRIES][FIELD_SIZE * 3 + 4])
{
    int count = 0;
    char *line = strtok((char *)data, "\n");

    while (line && count < MAX_ENTRIES) {
        if (*line) {
            if (strlen(line) >= FIELD_SIZE * 3 + 4)
                return -1;

            strcpy(entries[count], line);
            count++;
        }

        line = strtok(NULL, "\n");
    }

    return count;
}

static void show_entries(char entries[MAX_ENTRIES][FIELD_SIZE * 3 + 4],
                         int count, int show_password)
{
    for (int i = 0; i < count; i++) {
        char copy[FIELD_SIZE * 3 + 4];
        strcpy(copy, entries[i]);

        char *site = strtok(copy, "|");
        char *username = strtok(NULL, "|");
        char *password = strtok(NULL, "|");

        printf("\n%d. Website: %s\n", i + 1,
               site ? site : "");
        printf("   Username: %s\n", username ? username : "");

        if (show_password)
            printf("   Password: %s\n", password ? password : "");
        else
            printf("   Password: [hidden]\n");
    }
}

int password_manager_menu(const unsigned char *vek)
{
    unsigned char data[MAX_DATA] = {0};
    char entries[MAX_ENTRIES][FIELD_SIZE * 3 + 4];
    char site[FIELD_SIZE], username[FIELD_SIZE], password[FIELD_SIZE];
    int choice;

    while (1) {
        printf("\n===== VAULTX PASSWORD MANAGER =====\n");
        printf("1. Add password\n");
        printf("2. View saved passwords\n");
        printf("3. Delete one password\n");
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

        memset(data, 0, sizeof(data));
        int length = 0;

        if (!load_entries(data, &length, vek)) {
            printf("Password database could not be unlocked.\n");
            continue;
        }

        if (choice == 1) {
            printf("Website/app: ");
            if (!fgets(site, sizeof(site), stdin)) continue;
            site[strcspn(site, "\r\n")] = 0;

            printf("Username/email: ");
            if (!fgets(username, sizeof(username), stdin)) continue;
            username[strcspn(username, "\r\n")] = 0;

            printf("Password: ");
            if (!fgets(password, sizeof(password), stdin)) continue;
            password[strcspn(password, "\r\n")] = 0;

            if (!valid_field(site) ||
                !valid_field(username) ||
                !valid_field(password)) {
                printf("Fields cannot be empty or contain | characters.\n");
                OPENSSL_cleanse(password, sizeof(password));
                continue;
            }

            int added = snprintf((char *)data + length,
                                 MAX_DATA - length,
                                 "%s|%s|%s\n",
                                 site, username, password);

            OPENSSL_cleanse(password, sizeof(password));

            if (added < 0 || added >= MAX_DATA - length ||
                !encrypt_data(data, length + added, vek)) {
                printf("Could not save password.\n");
            } else {
                printf("Password saved in encrypted database.\n");
            }
        }
        else if (choice == 2 || choice == 3) {
            int count = get_entries(data, length, entries);

            if (count < 0) {
                printf("Database format is invalid.\n");
                continue;
            }

            if (count == 0) {
                printf("No passwords saved yet.\n");
                continue;
            }

            show_entries(entries, count, choice == 2);

            if (choice == 3) {
                int number;

                printf("\nEnter entry number to delete: ");

                if (scanf("%d", &number) != 1) {
                    while ((ch = getchar()) != '\n' && ch != EOF) {}
                    printf("Invalid input.\n");
                    continue;
                }

                while ((ch = getchar()) != '\n' && ch != EOF) {}

                if (number < 1 || number > count) {
                    printf("Invalid entry number.\n");
                    continue;
                }

                char confirm[16];
                printf("Confirm deletion? Type YES: ");

                if (!fgets(confirm, sizeof(confirm), stdin) ||
                    strcmp(confirm, "YES\n") != 0) {
                    printf("Cancelled.\n");
                    continue;
                }

                unsigned char rebuilt[MAX_DATA] = {0};
                int used = 0;

                for (int i = 0; i < count; i++) {
                    if (i == number - 1) continue;

                    int n = snprintf((char *)rebuilt + used,
                                     MAX_DATA - used,
                                     "%s\n", entries[i]);

                    if (n < 0 || n >= MAX_DATA - used) {
                        used = -1;
                        break;
                    }

                    used += n;
                }

                int saved;

                if (used < 0) {
                    saved = 0;
                } else if (used == 0) {
                    saved = remove(DB_FILE) == 0;
                } else {
                    saved = encrypt_data(rebuilt, used, vek);
                }

                OPENSSL_cleanse(rebuilt, sizeof(rebuilt));

                if (saved)
                    printf("Selected password deleted.\n");
                else
                    printf("Deletion or database update failed.\n");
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
