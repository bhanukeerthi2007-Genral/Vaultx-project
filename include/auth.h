
#ifndef AUTH_H
#define AUTH_H

#define VEK_SIZE 32
#define SALT_SIZE 16
#define MASTER_KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16

int generate_vek(unsigned char vek[VEK_SIZE]);

int derive_master_key(
    const char *password,
    const unsigned char salt[SALT_SIZE],
    unsigned char master_key[MASTER_KEY_SIZE]
);

int wrap_vek(
    const unsigned char vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    unsigned char nonce[NONCE_SIZE],
    unsigned char wrapped_vek[VEK_SIZE],
    unsigned char tag[TAG_SIZE]
);
int unwrap_vek(
    const unsigned char wrapped_vek[VEK_SIZE],
    const unsigned char master_key[MASTER_KEY_SIZE],
    const unsigned char nonce[NONCE_SIZE],
    const unsigned char tag[TAG_SIZE],
    unsigned char vek[VEK_SIZE]
);

/* Derive a recovery key from security answers */
int derive_recovery_key(
    const char *answers,
    const unsigned char salt[SALT_SIZE],
    unsigned char recovery_key[MASTER_KEY_SIZE]
);

#endif
