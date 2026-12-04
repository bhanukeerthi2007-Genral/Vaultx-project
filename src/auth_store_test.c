
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>

#include "../include/auth_store.h"

int main(void)
{
    char password[256];
    unsigned char vek[VEK_SIZE];

    printf("===== VaultX Permanent Vault Test =====\n");

    printf("Create a master password (minimum 12 characters): ");

    if (!fgets(password, sizeof(password), stdin))
        return 1;

    password[strcspn(password, "\r\n")] = '\0';

    if (!create_vault("data/vault.dat", password)) {
        printf("\nVault creation failed!\n");
        OPENSSL_cleanse(password, sizeof(password));
        return 1;
    }

    printf("\nVault created successfully!\n");

    printf("\nTesting correct password...\n");

    if (unlock_vault("data/vault.dat", password, vek)) {
        printf("Correct password: ACCEPTED!\n");
    } else {
        printf("Correct password: FAILED!\n");
        OPENSSL_cleanse(password, sizeof(password));
        return 1;
    }

    OPENSSL_cleanse(vek, sizeof(vek));

    printf("\nTesting wrong password...\n");

    if (!unlock_vault("data/vault.dat",
                      "Definitely-Wrong-Password",
                      vek)) {
        printf("Wrong password: REJECTED!\n");
    } else {
        printf("ERROR: Wrong password was accepted!\n");
        OPENSSL_cleanse(vek, sizeof(vek));
        OPENSSL_cleanse(password, sizeof(password));
        return 1;
    }

    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(password, sizeof(password));

    printf("\nPermanent vault test completed!\n");

    return 0;
}
