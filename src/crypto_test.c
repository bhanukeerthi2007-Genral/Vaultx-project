
#include <stdio.h>
#include <openssl/rand.h>
#include "../include/crypto.h"

int main(void)
{
    unsigned char key[32];

    /* Generate a random 256-bit test key. */
    if (RAND_bytes(key, sizeof(key)) != 1)
    {
        printf("Key generation failed!\n");
        return 1;
    }

    printf("Testing VaultX encryption...\n");

    if (!encrypt_file("test.txt", "test.vaultx", key))
    {
        printf("Encryption failed!\n");
        return 1;
    }

    printf("Encryption successful!\n");

    if (!decrypt_file("test.vaultx", "restored.txt", key))
    {
        printf("Decryption failed!\n");
        return 1;
    }

    printf("Decryption successful!\n");
    printf("Check restored.txt against test.txt\n");

    return 0;
}
