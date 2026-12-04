
#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include "../include/auth.h"

int main(void)
{
    unsigned char vek[VEK_SIZE];
    unsigned char recovered_vek[VEK_SIZE];

    unsigned char salt[SALT_SIZE];
    unsigned char master_key[MASTER_KEY_SIZE];
    unsigned char wrong_key[MASTER_KEY_SIZE];

    unsigned char nonce[NONCE_SIZE];
    unsigned char wrapped_vek[VEK_SIZE];
    unsigned char tag[TAG_SIZE];

    const char *password = "VaultX-Test-Password-2026";
    const char *wrong_password = "Wrong-Password-2026";

    /* Generate a random salt. */
    if (RAND_bytes(salt, SALT_SIZE) != 1)
    {
        printf("Salt generation failed!\n");
        return 1;
    }

    /* Generate the original VEK. */
    if (!generate_vek(vek))
    {
        printf("VEK generation failed!\n");
        return 1;
    }

    /* Derive key from master password. */
    if (!derive_master_key(password, salt, master_key))
    {
        printf("Master key generation failed!\n");
        return 1;
    }

    /* Protect the VEK. */
    if (!wrap_vek(vek, master_key, nonce,
                  wrapped_vek, tag))
    {
        printf("VEK protection failed!\n");
        return 1;
    }

    printf("VEK protection successful!\n");

    /* Test correct password. */
    if (!unwrap_vek(wrapped_vek, master_key,
                    nonce, tag, recovered_vek))
    {
        printf("Correct password test failed!\n");
        return 1;
    }

    if (CRYPTO_memcmp(vek, recovered_vek, VEK_SIZE) != 0)
    {
        printf("VEK comparison failed!\n");
        return 1;
    }

    printf("Correct password: SUCCESS!\n");

    /* Test wrong password. */
    if (!derive_master_key(wrong_password, salt, wrong_key))
    {
        printf("Wrong password key derivation failed!\n");
        return 1;
    }

    if (!unwrap_vek(wrapped_vek, wrong_key,
                    nonce, tag, recovered_vek))
    {
        printf("Wrong password: REJECTED!\n");
    }
    else
    {
        printf("SECURITY ERROR: Wrong password accepted!\n");
        return 1;
    }

    OPENSSL_cleanse(vek, sizeof(vek));
    OPENSSL_cleanse(recovered_vek, sizeof(recovered_vek));
    OPENSSL_cleanse(master_key, sizeof(master_key));
    OPENSSL_cleanse(wrong_key, sizeof(wrong_key));

    printf("\nVaultX authentication test completed!\n");

    return 0;
}
