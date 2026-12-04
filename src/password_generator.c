
#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include "password_generator.h"

int generate_password(int length,
                      int use_upper,
                      int use_lower,
                      int use_numbers,
                      int use_symbols)
{
    const char upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char lower[] = "abcdefghijklmnopqrstuvwxyz";
    const char numbers[] = "0123456789";
    const char symbols[] = "!@#$%^&*()-_=+";

    char charset[100] = {0};
    int count = 0;

    if (length < 8 || length > 128)
    {
        printf("Password length must be between 8 and 128.\n");
        return 0;
    }

    if (use_upper)
        strcat(charset, upper), count += strlen(upper);
    if (use_lower)
        strcat(charset, lower), count += strlen(lower);
    if (use_numbers)
        strcat(charset, numbers), count += strlen(numbers);
    if (use_symbols)
        strcat(charset, symbols), count += strlen(symbols);

    if (count == 0)
    {
        printf("Select at least one character type.\n");
        return 0;
    }

    unsigned char random_bytes[128];

    if (RAND_bytes(random_bytes, length) != 1)
    {
        printf("Secure random generation failed.\n");
        return 0;
    }

    printf("\nGenerated password: ");

    for (int i = 0; i < length; i++)
    {
        printf("%c", charset[random_bytes[i] % count]);
    }

    printf("\n");
    return 1;
}
