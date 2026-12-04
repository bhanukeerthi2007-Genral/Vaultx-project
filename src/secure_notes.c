#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <windows.h>
#include "secure_notes.h"

#define NOTES_FILE "data/notes.vaultx"
#define TEMP_FILE "data/notes.tmp"
#define MAX_NOTES 65536
#define NONCE_SIZE 12
#define TAG_SIZE 16

static int save_notes(const unsigned char *data, int length,
                      const unsigned char *vek)
{
    unsigned char nonce[NONCE_SIZE];
    unsigned char tag[TAG_SIZE];
    unsigned char encrypted[MAX_NOTES + 16];
    int out = 0, total = 0;

    if (length < 0 || length > MAX_NOTES) return 0;
    if (RAND_bytes(nonce, NONCE_SIZE) != 1) return 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;

    int ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            NONCE_SIZE, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, vek, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, encrypted, &out, data, length) == 1;

    total = out;

    if (ok)
        ok = EVP_EncryptFinal_ex(ctx, encrypted + total, &out) == 1;

    total += out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                 TAG_SIZE, tag) == 1;

    EVP_CIPHER_CTX_free(ctx);

    if (!ok) return 0;

    FILE *f = fopen(TEMP_FILE, "wbx");
    if (!f) return 0;

    ok = fwrite(nonce, 1, NONCE_SIZE, f) == NONCE_SIZE &&
         fwrite(encrypted, 1, total, f) == (size_t)total &&
         fwrite(tag, 1, TAG_SIZE, f) == TAG_SIZE;

    if (fclose(f) != 0) ok = 0;

    if (!ok) {
        remove(TEMP_FILE);
    } else if (!MoveFileExA(TEMP_FILE, NOTES_FILE,
                            MOVEFILE_REPLACE_EXISTING |
                            MOVEFILE_WRITE_THROUGH)) {
        remove(TEMP_FILE);
        ok = 0;
    }

    OPENSSL_cleanse(encrypted, sizeof(encrypted));
    OPENSSL_cleanse(tag, sizeof(tag));

    return ok;
}

static int load_notes(unsigned char *data, int *length,
                      const unsigned char *vek)
{
    unsigned char nonce[NONCE_SIZE];
    unsigned char tag[TAG_SIZE];
    unsigned char encrypted[MAX_NOTES + 16];

    FILE *f = fopen(NOTES_FILE, "rb");
    if (!f) return 0;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);

    if (size < NONCE_SIZE + TAG_SIZE ||
        size > MAX_NOTES + NONCE_SIZE + TAG_SIZE) {
        fclose(f);
        return 0;
    }

    rewind(f);

    size_t encrypted_size = size - NONCE_SIZE - TAG_SIZE;

    int ok = fread(nonce, 1, NONCE_SIZE, f) == NONCE_SIZE &&
             fread(encrypted, 1, encrypted_size, f) == encrypted_size &&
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
        EVP_DecryptUpdate(ctx, data, &out, encrypted,
                          (int)encrypted_size) == 1;

    total = out;

    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                                 TAG_SIZE, tag) == 1;

    if (ok)
        ok = EVP_DecryptFinal_ex(ctx, data + total, &out) == 1;

    total += out;

    EVP_CIPHER_CTX_free(ctx);

    OPENSSL_cleanse(encrypted, sizeof(encrypted));
    OPENSSL_cleanse(tag, sizeof(tag));

    if (!ok) {
        OPENSSL_cleanse(data, MAX_NOTES);
        return 0;
    }

    *length = total;
    return 1;
}

int secure_notes_menu(const unsigned char *vek)
{
    unsigned char data[MAX_NOTES] = {0};
    char note[4096];
    int choice, length = 0;

    while (1) {
        printf("\n===== VAULTX SECURE NOTES =====\n");
        printf("1. Add note\n");
        printf("2. View notes\n");
        printf("3. Delete all notes\n");
        printf("4. Back\n");
        printf("Choice: ");

        if (scanf("%d", &choice) != 1) {
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) {}
            printf("Invalid choice.\n");
            continue;
        }

        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}

        if (choice == 4) break;

        if (choice == 1) {
            length = 0;

            FILE *check = fopen(NOTES_FILE, "rb");
            if (check) {
                fclose(check);

                if (!load_notes(data, &length, vek)) {
                    printf("Could not unlock notes.\n");
                    continue;
                }
            }

            printf("Enter note (one line): ");
            if (!fgets(note, sizeof(note), stdin)) continue;

            note[strcspn(note, "\r\n")] = 0;

            if (!note[0]) {
                printf("Note cannot be empty.\n");
                continue;
            }

            int added = snprintf((char *)data + length,
                                 MAX_NOTES - length,
                                 "%s\n", note);

            if (added < 0 || added >= MAX_NOTES - length ||
                !save_notes(data, length + added, vek)) {
                printf("Could not save note.\n");
            } else {
                printf("Note saved in encrypted storage.\n");
            }
        }
        else if (choice == 2) {
            if (load_notes(data, &length, vek)) {
                printf("\nYour notes:\n%.*s\n", length, data);
            } else {
                printf("No notes found or unable to unlock notes.\n");
            }
        }
        else if (choice == 3) {
            char confirm[16];

            printf("Delete ALL notes? Type YES: ");

            if (fgets(confirm, sizeof(confirm), stdin) &&
                strcmp(confirm, "YES\n") == 0) {
                if (remove(NOTES_FILE) == 0)
                    printf("Notes deleted.\n");
                else
                    printf("No notes found or deletion failed.\n");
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
    OPENSSL_cleanse(note, sizeof(note));
    return 1;
}