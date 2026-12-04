#ifndef CRYPTO_H
#define CRYPTO_H

int encrypt_file(const char *input_file,
                 const char *output_file,
                 const unsigned char *key);

int decrypt_file(const char *input_file,
                 const char *output_file,
                 const unsigned char *key);

#endif