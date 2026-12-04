
#ifndef AUTH_STORE_H
#define AUTH_STORE_H

#include "auth.h"

int create_vault(const char *filename, const char *password);

int unlock_vault(
    const char *filename,
    const char *password,
    unsigned char vek[VEK_SIZE]
);

#endif
