
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <windows.h>
#include <openssl/crypto.h>

#include "auth.h"
#include "auth_store.h"
#include "password_manager.h"
#include "file_locker.h"
#include "password_generator.h"
#include "secure_notes.h"

#define INPUT_SIZE 1024
#define VAULT_FILE "data/vault.dat"

static const char *security_questions[] = {
    "What was the name of your first school?",
    "What was your childhood nickname?",
    "What was the name of your first pet?",
    "In which city were you born?",
    "What was your favourite childhood game?",
    "What was the first book you remember reading?"
};

/* ---------------- INPUT FUNCTIONS ---------------- */

void remove_newline(char *text)
{
    text[strcspn(text, "\n")] = '\0';
}

int read_input(const char *prompt, char *buffer, size_t size)
{
    printf("%s", prompt);

    if (fgets(buffer, (int)size, stdin) == NULL)
        return 0;

    if (strchr(buffer, '\n') == NULL && !feof(stdin))
    {
        int ch;

        while ((ch = getchar()) != '\n' && ch != EOF)
        {
        }

        printf("Input too long. Please try again.\n");
        return 0;
    }

    remove_newline(buffer);
    return 1;
}

int read_integer(const char *prompt, int *value)
{
    char buffer[INPUT_SIZE];
    char *end;
    long number;

    if (!read_input(prompt, buffer, sizeof(buffer)))
        return 0;

    number = strtol(buffer, &end, 10);

    while (isspace((unsigned char)*end))
        end++;

    if (buffer[0] == '\0' || *end != '\0')
    {
        printf("Please enter a valid number.\n");
        return 0;
    }

    if (number < 0 || number > 100000)
    {
        printf("Invalid number.\n");
        return 0;
    }

    *value = (int)number;
    return 1;
}

int read_yes_no(const char *prompt)
{
    char answer[INPUT_SIZE];

    while (1)
    {
        if (!read_input(prompt, answer, sizeof(answer)))
            continue;

        if (answer[0] == 'y' || answer[0] == 'Y')
            return 1;

        if (answer[0] == 'n' || answer[0] == 'N')
            return 0;

        printf("Enter Y or N.\n");
    }
}

int read_new_master_password(char *password, size_t size)
{
    char confirmation[INPUT_SIZE];

    while (1)
    {
        if (!read_input("Enter new master password: ",
                        password, size))
            continue;

        if (strlen(password) < 12)
        {
            printf("Password must contain at least 12 characters.\n");
            continue;
        }

        if (!read_input("Confirm new master password: ",
                        confirmation, sizeof(confirmation)))
            continue;

        if (strcmp(password, confirmation) != 0)
        {
            printf("Passwords do not match. Try again.\n");
            OPENSSL_cleanse(confirmation, sizeof(confirmation));
            continue;
        }

        OPENSSL_cleanse(confirmation, sizeof(confirmation));
        return 1;
    }
}

/* ---------------- SECURITY QUESTIONS ---------------- */

void display_security_questions(void)
{
    int i;

    printf("\n========== SECURITY QUESTIONS ==========\n");

    for (i = 0; i < 6; i++)
        printf("%d. %s\n", i + 1, security_questions[i]);

    printf("========================================\n");
}

int select_security_questions(
    int question_ids[SECURITY_QUESTION_COUNT])
{
    int i, j, choice;

    display_security_questions();

    printf("\nSelect THREE different questions.\n");

    for (i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        while (1)
        {
            char prompt[100];

            snprintf(prompt, sizeof(prompt),
                     "Choose question %d (1-6): ", i + 1);

            if (!read_integer(prompt, &choice))
                continue;

            if (choice < 1 || choice > 6)
            {
                printf("Choose a number between 1 and 6.\n");
                continue;
            }

            for (j = 0; j < i; j++)
            {
                if (question_ids[j] == choice)
                    break;
            }

            if (j != i)
            {
                printf("You already selected that question.\n");
                continue;
            }

            question_ids[i] = choice;
            break;
        }
    }

    return 1;
}

int security_question_setup_menu(const char *master_password)
{
    int question_ids[SECURITY_QUESTION_COUNT];
    char answers[SECURITY_QUESTION_COUNT][INPUT_SIZE];
    const char *answer_pointers[SECURITY_QUESTION_COUNT];
    int i, success;

    printf("\n========================================\n");
    printf("       SET UP SECURITY QUESTIONS\n");
    printf("========================================\n");

    select_security_questions(question_ids);

    for (i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        printf("\n%s\n", security_questions[question_ids[i] - 1]);

        while (1)
        {
            if (read_input("Enter your answer: ",
                           answers[i], sizeof(answers[i])) &&
                strlen(answers[i]) >= 2)
                break;

            printf("Answer must contain at least 2 characters.\n");
        }

        answer_pointers[i] = answers[i];
    }

    success = setup_security_questions(
        VAULT_FILE,
        master_password,
        question_ids,
        answer_pointers
    );

    OPENSSL_cleanse(answers, sizeof(answers));
    OPENSSL_cleanse(question_ids, sizeof(question_ids));

    if (success)
    {
        printf("\nSecurity questions configured successfully!\n");
        return 1;
    }

    printf("\nCould not configure security questions.\n");
    return 0;
}

/* ---------------- FORGOT PASSWORD ---------------- */

int forgot_password_menu(void)
{
    int question_ids[SECURITY_QUESTION_COUNT];
    char answers[SECURITY_QUESTION_COUNT][INPUT_SIZE];
    const char *answer_pointers[SECURITY_QUESTION_COUNT];
    char new_password[INPUT_SIZE];
    int i, success;

    printf("\n========================================\n");
    printf("          VAULTX ACCOUNT RECOVERY\n");
    printf("========================================\n");

    if (!vault_has_security_questions(VAULT_FILE))
    {
        printf("Security questions have not been configured.\n");
        return 0;
    }

    if (!get_security_question_ids(VAULT_FILE, question_ids))
    {
        printf("Could not load security questions.\n");
        return 0;
    }

    printf("\nAnswer all three security questions.\n");

    for (i = 0; i < SECURITY_QUESTION_COUNT; i++)
    {
        printf("\n%s\n", security_questions[question_ids[i] - 1]);

        if (!read_input("Your answer: ",
                        answers[i], sizeof(answers[i])))
        {
            printf("Could not read answer.\n");
            OPENSSL_cleanse(answers, sizeof(answers));
            OPENSSL_cleanse(question_ids, sizeof(question_ids));
            return 0;
        }

        answer_pointers[i] = answers[i];
    }

    printf("\nEnter a new master password.\n");

    if (!read_new_master_password(new_password,
                                  sizeof(new_password)))
    {
        OPENSSL_cleanse(answers, sizeof(answers));
        OPENSSL_cleanse(question_ids, sizeof(question_ids));
        return 0;
    }

    success = recover_with_security_questions(
        VAULT_FILE,
        question_ids,
        answer_pointers,
        new_password
    );

    OPENSSL_cleanse(answers, sizeof(answers));
    OPENSSL_cleanse(question_ids, sizeof(question_ids));
    OPENSSL_cleanse(new_password, sizeof(new_password));

    if (success)
    {
        printf("\nMaster password successfully recovered!\n");
        printf("You can now log in using your new password.\n");
        return 1;
    }

    printf("\nRecovery failed. Your answers may be incorrect.\n");
    return 0;
}

/* ---------------- CHANGE MASTER PASSWORD ---------------- */

void reset_password_menu(void)
{
    char current_password[INPUT_SIZE];
    char new_password[INPUT_SIZE];
    int success;

    printf("\n========== CHANGE MASTER PASSWORD ==========\n");

    if (!read_input("Enter current master password: ",
                    current_password, sizeof(current_password)))
        return;

    if (!read_new_master_password(new_password,
                                  sizeof(new_password)))
    {
        OPENSSL_cleanse(current_password, sizeof(current_password));
        return;
    }

    success = reset_master_password(
        VAULT_FILE,
        current_password,
        new_password
    );

    OPENSSL_cleanse(current_password, sizeof(current_password));
    OPENSSL_cleanse(new_password, sizeof(new_password));

    if (success)
        printf("\nMaster password changed successfully!\n");
    else
        printf("\nPassword change failed. Check your current password.\n");
}

/* ---------------- FACTORY RESET ---------------- */

int clear_directory_contents(const char *directory)
{
    WIN32_FIND_DATAA find_data;
    HANDLE search_handle;
    char search_path[MAX_PATH];
    char child_path[MAX_PATH];
    DWORD final_error;

    if (snprintf(search_path, sizeof(search_path),
                 "%s\\*", directory) >= (int)sizeof(search_path))
        return 0;

    search_handle = FindFirstFileA(search_path, &find_data);

    if (search_handle == INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();

        return error == ERROR_FILE_NOT_FOUND ||
               error == ERROR_PATH_NOT_FOUND;
    }

    do
    {
        if (strcmp(find_data.cFileName, ".") == 0 ||
            strcmp(find_data.cFileName, "..") == 0)
            continue;

        if (snprintf(child_path, sizeof(child_path),
                     "%s\\%s", directory,
                     find_data.cFileName) >= (int)sizeof(child_path))
        {
            FindClose(search_handle);
            return 0;
        }

        if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        {
            if (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            {
                FindClose(search_handle);
                return 0;
            }

            if (!clear_directory_contents(child_path))
            {
                FindClose(search_handle);
                return 0;
            }

            if (!RemoveDirectoryA(child_path))
            {
                FindClose(search_handle);
                return 0;
            }
        }
        else
        {
            if (!DeleteFileA(child_path))
            {
                FindClose(search_handle);
                return 0;
            }
        }

    } while (FindNextFileA(search_handle, &find_data));

    final_error = GetLastError();
    FindClose(search_handle);

    return final_error == ERROR_NO_MORE_FILES;
}

int ensure_data_directory(const char *path)
{
    if (CreateDirectoryA(path, NULL))
        return 1;

    return GetLastError() == ERROR_ALREADY_EXISTS;
}

int factory_reset_menu(void)
{
    char current_password[INPUT_SIZE];
    char confirmation[INPUT_SIZE];
    unsigned char test_vek[VEK_SIZE];
    int success;

    printf("\n========================================\n");
    printf("           VAULTX FACTORY RESET\n");
    printf("========================================\n");

    printf("WARNING: This will permanently erase:\n");
    printf("- Master vault and recovery settings\n");
    printf("- All saved passwords\n");
    printf("- All secure notes\n");
    printf("- All encrypted files\n");
    printf("- All vault backups and temporary data\n");
    printf("- Exported files stored inside data/export\n");

    printf("\nYour source code and executable will NOT be deleted.\n");

    if (!read_input("\nEnter current master password: ",
                    current_password, sizeof(current_password)))
        return 0;

    if (!unlock_vault(VAULT_FILE, current_password, test_vek))
    {
        printf("\nIncorrect master password. Reset cancelled.\n");

        OPENSSL_cleanse(current_password, sizeof(current_password));
        OPENSSL_cleanse(test_vek, sizeof(test_vek));
        return 0;
    }

    OPENSSL_cleanse(current_password, sizeof(current_password));
    OPENSSL_cleanse(test_vek, sizeof(test_vek));

    printf("\nFinal confirmation required.\n");

    if (!read_input("Type RESET to permanently erase VaultX data: ",
                    confirmation, sizeof(confirmation)))
        return 0;

    if (strcmp(confirmation, "RESET") != 0)
    {
        printf("\nFactory reset cancelled.\n");
        OPENSSL_cleanse(confirmation, sizeof(confirmation));
        return 0;
    }

    OPENSSL_cleanse(confirmation, sizeof(confirmation));

    printf("\nResetting VaultX...\n");

    if (!clear_directory_contents("data"))
    {
        printf("\nERROR: Could not completely clear VaultX data.\n");
        printf("Some files may still remain. Check whether they are open.\n");
        return 0;
    }

    if (!ensure_data_directory("data/files") ||
        !ensure_data_directory("data/notes") ||
        !ensure_data_directory("data/temp") ||
        !ensure_data_directory("data/export"))
    {
        printf("\nData was cleared, but some folders could not be recreated.\n");
        return 0;
    }

    printf("\n========================================\n");
    printf("       FACTORY RESET SUCCESSFUL!\n");
    printf("========================================\n");

    printf("All VaultX data has been erased.\n");
    printf("Your old master password is no longer valid.\n");
    printf("\nClose and launch VaultX again to create a new vault.\n");

    return 1;
}

/* ---------------- FILE LOCKER MENU ---------------- */

void file_locker_menu(const unsigned char *vek)
{
    int choice;

    while (1)
    {
        printf("\n========== PRIVATE FILE LOCKER ==========\n");
        printf("1. Import and encrypt a file\n");
        printf("2. List stored files\n");
        printf("3. Open a stored file\n");
        printf("4. Decrypt and export a file\n");
        printf("5. Delete a stored file\n");
        printf("6. Back to main menu\n");
        printf("=========================================\n");

        if (!read_integer("Enter choice: ", &choice))
            continue;

        switch (choice)
        {
            case 1:
                import_file_prompt(vek);
                break;

            case 2:
                list_files();
                break;

            case 3:
                select_and_open_file(vek);
                break;

            case 4:
                select_and_export_file(vek);
                break;

            case 5:
                select_and_delete_file();
                break;

            case 6:
                return;

            default:
                printf("Invalid choice.\n");
        }
    }
}

/* ---------------- PASSWORD GENERATOR MENU ---------------- */

void password_generator_menu(void)
{
    int length;
    int upper, lower, numbers, symbols;

    printf("\n========== PASSWORD GENERATOR ==========\n");

    while (1)
    {
        if (!read_integer("Enter password length (8-128): ",
                          &length))
            continue;

        if (length < 8 || length > 128)
        {
            printf("Length must be between 8 and 128.\n");
            continue;
        }

        break;
    }

    upper = read_yes_no("Include uppercase letters? (Y/N): ");
    lower = read_yes_no("Include lowercase letters? (Y/N): ");
    numbers = read_yes_no("Include numbers? (Y/N): ");
    symbols = read_yes_no("Include symbols? (Y/N): ");

    if (!upper && !lower && !numbers && !symbols)
    {
        printf("Select at least one character type.\n");
        return;
    }

    printf("\nGenerated password:\n");

    if (!generate_password(length, upper, lower, numbers, symbols))
        printf("Password generation failed.\n");
}

/* ---------------- MAIN MENU ---------------- */

void main_menu(const unsigned char *vek)
{
    int choice;

    while (1)
    {
        printf("\n========================================\n");
        printf("              VAULTX MENU\n");
        printf("========================================\n");
        printf("1. Password Manager\n");
        printf("2. Private File Locker\n");
        printf("3. Secure Notes\n");
        printf("4. Password Generator\n");
        printf("5. Change Master Password\n");
        printf("6. Factory Reset Vault\n");
        printf("7. Exit VaultX\n");
        printf("========================================\n");

        if (!read_integer("Enter your choice: ", &choice))
            continue;

        switch (choice)
        {
            case 1:
                password_manager_menu(vek);
                break;

            case 2:
                file_locker_menu(vek);
                break;

            case 3:
                secure_notes_menu(vek);
                break;

            case 4:
                password_generator_menu();
                break;

            case 5:
                reset_password_menu();
                break;

            case 6:
                if (factory_reset_menu())
                    return;
                break;

            case 7:
                printf("\nLocking VaultX. Goodbye!\n");
                return;

            default:
                printf("Invalid choice. Try again.\n");
        }
    }
}

/* ---------------- MAIN FUNCTION ---------------- */

int main(void)
{
    FILE *vault_check;
    int choice;
    int unlocked = 0;

    char password[INPUT_SIZE];
    unsigned char vek[VEK_SIZE];

    printf("\n");
    printf("========================================\n");
    printf("             WELCOME TO VAULTX\n");
    printf("       Your Personal Secure Vault\n");
    printf("========================================\n");

    if (!ensure_data_directory("data"))
    {
        printf("Could not access the data directory.\n");
        return 1;
    }

    vault_check = fopen(VAULT_FILE, "rb");

    if (vault_check == NULL)
    {
        printf("\nNo existing vault found.\n");
        printf("Let's create your VaultX account.\n");

        if (!read_new_master_password(password, sizeof(password)))
            return 1;

        if (!create_vault(VAULT_FILE, password))
        {
            printf("\nVault creation failed.\n");
            OPENSSL_cleanse(password, sizeof(password));
            return 1;
        }

        OPENSSL_cleanse(password, sizeof(password));
        printf("\nVault created successfully!\n");
    }
    else
    {
        fclose(vault_check);
    }

    /* ---------------- LOGIN / RECOVERY ---------------- */

    while (!unlocked)
    {
        printf("\n========== VAULTX AUTHENTICATION ==========\n");
        printf("1. Login with master password\n");
        printf("2. Forgot master password?\n");
        printf("3. Exit\n");

        if (!read_integer("Choose an option: ", &choice))
            continue;

        if (choice == 1)
        {
            if (!read_input("Enter master password: ",
                            password, sizeof(password)))
                continue;

            if (unlock_vault(VAULT_FILE, password, vek))
            {
                unlocked = 1;
                printf("\nVault unlocked successfully!\n");
            }
            else
            {
                printf("\nIncorrect password or unable to unlock vault.\n");
            }

            OPENSSL_cleanse(password, sizeof(password));
        }
        else if (choice == 2)
        {
            if (forgot_password_menu())
                printf("\nPlease log in with your new master password.\n");
        }
        else if (choice == 3)
        {
            printf("\nExiting VaultX.\n");
            OPENSSL_cleanse(vek, sizeof(vek));
            return 0;
        }
        else
        {
            printf("Invalid choice.\n");
        }
    }

    /* ---------------- FIRST-TIME QUESTION SETUP ---------------- */

    if (!vault_has_security_questions(VAULT_FILE))
    {
        printf("\nYour vault does not have security questions configured.\n");

        if (!read_input("Enter your master password to verify setup: ",
                        password, sizeof(password)))
        {
            OPENSSL_cleanse(vek, sizeof(vek));
            return 1;
        }

        if (!security_question_setup_menu(password))
        {
            printf("\nSecurity question setup was not completed.\n");
            printf("You can configure them next time you log in.\n");
        }

        OPENSSL_cleanse(password, sizeof(password));
    }

    /* ---------------- OPEN VAULT ---------------- */

    main_menu(vek);

    OPENSSL_cleanse(vek, sizeof(vek));

    printf("\nVaultX closed successfully.\n");

    return 0;
}
