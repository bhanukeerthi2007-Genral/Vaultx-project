
#ifndef AUTH_STORE_H
#define AUTH_STORE_H

#include "auth.h"

#define SECURITY_QUESTION_COUNT 3

/* Create a new vault */
int create_vault(const char *filename, const char *password);

/* Unlock an existing vault */
int unlock_vault(
    const char *filename,
    const char *password,
    unsigned char vek[VEK_SIZE]
);

/* Check whether security questions are configured */
int vault_has_security_questions(const char *filename);
/* Retrieve the three configured security-question IDs */
int get_security_question_ids(
    const char *filename,
    int question_ids[SECURITY_QUESTION_COUNT]
);

/* Configure three security questions */
int setup_security_questions(
    const char *filename,
    const char *master_password,
    const int question_ids[SECURITY_QUESTION_COUNT],
    const char *answers[SECURITY_QUESTION_COUNT]
);

/* Recover the vault using security answers and set a new password */
int recover_with_security_questions(
    const char *filename,
    const int question_ids[SECURITY_QUESTION_COUNT],
    const char *answers[SECURITY_QUESTION_COUNT],
    const char *new_master_password
);

/* Change master password while logged in */
int reset_master_password(
    const char *filename,
    const char *current_password,
    const char *new_password
);

#endif
