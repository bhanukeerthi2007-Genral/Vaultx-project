
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <openssl/crypto.h>

#include "password_manager.h"
#include "auth_store.h"
#include "file_locker.h"
#include "password_generator.h"
#include "secure_notes.h"

#define INPUT_SIZE 1024

void clear_input(void)
{
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF)
    {
    }
}

void remove_newline(char *text)
{
    text[strcspn(text, "\r\n")] = '\0';
}

int read_password(const char *prompt, char password[INPUT_SIZE])
{
    printf("%s", prompt);

    if (!fgets(password, INPUT_SIZE, stdin))
        return 0;

    remove_newline(password);
    return 1;
}

int vault_exists(void)
{
    DWORD attributes = GetFileAttributesA("data\\vault.dat");

    if (attributes != INVALID_FILE_ATTRIBUTES)
        return !(attributes & FILE_ATTRIBUTE_DIRECTORY);

    DWORD error = GetLastError();

    if (error == ERROR_FILE_NOT_FOUND ||
        error == ERROR_PATH_NOT_FOUND)
        return 0;

    return -1;
}

int first_time_setup(unsigned char *vek)
{
    char password[INPUT_SIZE] = {0};
    char confirm[INPUT_SIZE] = {0};

    printf("\n===== WELCOME TO VAULTX =====\n");
    printf("No existing vault was found.\n");
    printf("Let's create your new vault!\n\n");

    if (!read_password("Create master password: ", password))
        goto failure;

    if (strlen(password) == 0)
    {
        printf("Password cannot be empty.\n");
        goto failure;
    }

    if (!read_password("Confirm master password: ", confirm))
        goto failure;

    if (strcmp(password, confirm) != 0)
    {
        printf("Passwords do not match.\n");
        goto failure;
    }

    if (!create_vault("data/vault.dat", password))
    {
        printf("Could not create vault.\n");
        goto failure;
    }

    if (!unlock_vault("data/vault.dat", password, vek))
    {
        printf("Vault created, but unlocking failed.\n");
        goto failure;
    }

    printf("\nNew VaultX vault created successfully!\n");

    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(confirm, sizeof(confirm));

    return 1;

failure:
    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(confirm, sizeof(confirm));
    return 0;
}

void file_locker_menu(const unsigned char *vek)
{
    char choice[20];

    while (1)
    {
        printf("\n===== PRIVATE FILE LOCKER =====\n");
        printf("1. Drag and drop file to encrypt\n");
        printf("2. List encrypted files\n");
        printf("3. Select and open encrypted file\n");
        printf("4. Select and decrypt/export file\n");
        printf("5. Select and delete encrypted file\n");
        printf("6. Back to main menu\n");
        printf("Enter choice: ");

        if (!fgets(choice, sizeof(choice), stdin))
            return;

        remove_newline(choice);

        if (strcmp(choice, "1") == 0)
            import_file_prompt(vek);
        else if (strcmp(choice, "2") == 0)
            list_files();
        else if (strcmp(choice, "3") == 0)
            select_and_open_file(vek);
        else if (strcmp(choice, "4") == 0)
            select_and_export_file(vek);
        else if (strcmp(choice, "5") == 0)
            select_and_delete_file();
        else if (strcmp(choice, "6") == 0)
            break;
        else
            printf("Invalid choice. Try again.\n");
    }
}

void password_generator_menu(void)
{
    int length;
    int upper, lower, numbers, symbols;

    printf("\n===== PASSWORD GENERATOR =====\n");

    printf("Password length (8-128): ");
    if (scanf("%d", &length) != 1)
    {
        clear_input();
        printf("Invalid length.\n");
        return;
    }

    printf("Include uppercase? (1=yes, 0=no): ");
    if (scanf("%d", &upper) != 1)
    {
        clear_input();
        printf("Invalid choice.\n");
        return;
    }

    printf("Include lowercase? (1=yes, 0=no): ");
    if (scanf("%d", &lower) != 1)
    {
        clear_input();
        printf("Invalid choice.\n");
        return;
    }

    printf("Include numbers? (1=yes, 0=no): ");
    if (scanf("%d", &numbers) != 1)
    {
        clear_input();
        printf("Invalid choice.\n");
        return;
    }

    printf("Include symbols? (1=yes, 0=no): ");
    if (scanf("%d", &symbols) != 1)
    {
        clear_input();
        printf("Invalid choice.\n");
        return;
    }

    clear_input();

    if ((upper != 0 && upper != 1) ||
        (lower != 0 && lower != 1) ||
        (numbers != 0 && numbers != 1) ||
        (symbols != 0 && symbols != 1))
    {
        printf("Use only 1 or 0 for the choices.\n");
        return;
    }

    generate_password(length, upper, lower, numbers, symbols);
}

void recovery_setup_menu(void)
{
    char master_password[INPUT_SIZE] = {0};
    char recovery_password[INPUT_SIZE] = {0};
    char confirm_password[INPUT_SIZE] = {0};

    if (vault_has_recovery("data/vault.dat"))
    {
        printf("\nA recovery password is already configured.\n");
        goto cleanup;
    }

    printf("\n===== SET UP RECOVERY PASSWORD =====\n");
    printf("Your recovery password must be at least 12 characters.\n");
    printf("It must differ from your master password.\n");

    if (!read_password("Enter current master password: ", master_password))
        goto cleanup;

    if (!read_password("Create recovery password: ", recovery_password))
        goto cleanup;

    if (!read_password("Confirm recovery password: ", confirm_password))
        goto cleanup;

    if (strlen(recovery_password) < 12)
    {
        printf("Recovery password must contain at least 12 characters.\n");
        goto cleanup;
    }

    if (strcmp(recovery_password, confirm_password) != 0)
    {
        printf("Recovery passwords do not match.\n");
        goto cleanup;
    }

    if (strcmp(master_password, recovery_password) == 0)
    {
        printf("Recovery password must differ from master password.\n");
        goto cleanup;
    }

    if (add_recovery_password(
            "data/vault.dat",
            master_password,
            recovery_password))
    {
        printf("\nRecovery password configured successfully!\n");
        printf("Keep it somewhere safe and private.\n");
    }
    else
    {
        printf("\nRecovery setup failed.\n");
    }

cleanup:
    OPENSSL_cleanse(master_password, sizeof(master_password));
    OPENSSL_cleanse(recovery_password, sizeof(recovery_password));
    OPENSSL_cleanse(confirm_password, sizeof(confirm_password));
}

int main(void)
{
    char password[INPUT_SIZE] = {0};
    char choice[20];

    unsigned char vek[VEK_SIZE] = {0};

    printf("================================\n");
    printf("          VAULTX\n");
    printf("================================\n");

    int exists = vault_exists();

    if (exists == 0)
    {
        if (!first_time_setup(vek))
            return 1;
    }
    else if (exists == 1)
    {
        if (!read_password(
                "Enter master password or recovery password: ",
                password))
            return 1;

        if (!unlock_vault("data/vault.dat", password, vek))
        {
            printf("\nIncorrect password or vault error.\n");
            OPENSSL_cleanse(password, sizeof(password));
            return 1;
        }

        OPENSSL_cleanse(password, sizeof(password));
        printf("\nVault unlocked successfully!\n");
    }
    else
    {
        printf("\nCannot access vault location.\n");
        return 1;
    }

    while (1)
    {
        printf("\n========== VAULTX MAIN MENU ==========\n");
        printf("1. Password Manager\n");
        printf("2. Private File Locker\n");
        printf("3. Secure Notes\n");
        printf("4. Password Generator\n");
        printf("5. Set up Recovery Password\n");
        printf("6. Exit\n");
        printf("Enter choice: ");

        if (!fgets(choice, sizeof(choice), stdin))
            break;

        remove_newline(choice);

        if (strcmp(choice, "1") == 0)
            password_manager_menu(vek);
        else if (strcmp(choice, "2") == 0)
            file_locker_menu(vek);
        else if (strcmp(choice, "3") == 0)
            secure_notes_menu(vek);
        else if (strcmp(choice, "4") == 0)
            password_generator_menu();
        else if (strcmp(choice, "5") == 0)
            recovery_setup_menu();
        else if (strcmp(choice, "6") == 0)
        {
            printf("\nLocking VaultX. Goodbye!\n");
            break;
        }
        else
            printf("Invalid choice. Try again.\n");
    }

    OPENSSL_cleanse(vek, sizeof(vek));

    return 0;
}
