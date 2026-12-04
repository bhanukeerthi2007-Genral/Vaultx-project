
#ifndef AUTH_STORE_H
#define AUTH_STORE_H

#include "auth.h"

int create_vault(const char *filename, const char *password);

int unlock_vault(
    const char *filename,
    const char *password,
    unsigned char vek[VEK_SIZE]
);

/* Check whether recovery password has been configured */
int vault_has_recovery(const char *filename);

/* Add recovery password to an existing vault */
int add_recovery_password(
    const char *filename,
    const char *master_password,
    const char *recovery_password
);

#endif
