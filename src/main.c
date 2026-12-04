
#include <stdio.h>
#include <string.h>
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

void file_locker_menu(const unsigned char *vek)
{
    char choice[20];
    char source[INPUT_SIZE];
    char stored[INPUT_SIZE];
    char destination[INPUT_SIZE];

    while (1)
    {
        printf("\n===== PRIVATE FILE LOCKER =====\n");
        printf("1. Import and encrypt file\n");
        printf("2. List stored files\n");
        printf("3. Decrypt and export file\n");
        printf("4. Delete encrypted file\n");
        printf("5. Back to main menu\n");
        printf("Enter choice: ");

        if (!fgets(choice, sizeof(choice), stdin))
            return;

        remove_newline(choice);

        if (strcmp(choice, "1") == 0)
        {
            printf("Enter source file path: ");
            if (fgets(source, sizeof(source), stdin))
            {
                remove_newline(source);
                import_file(source, vek);
            }
        }
        else if (strcmp(choice, "2") == 0)
        {
            list_files();
        }
        else if (strcmp(choice, "3") == 0)
        {
            printf("Enter encrypted filename: ");
            if (!fgets(stored, sizeof(stored), stdin))
                continue;

            remove_newline(stored);

            printf("Enter destination path: ");
            if (!fgets(destination, sizeof(destination), stdin))
                continue;

            remove_newline(destination);

            export_file(stored, destination, vek);
        }
        else if (strcmp(choice, "4") == 0)
        {
            printf("Enter encrypted filename: ");

            if (fgets(stored, sizeof(stored), stdin))
            {
                remove_newline(stored);
                delete_stored_file(stored);
            }
        }
        else if (strcmp(choice, "5") == 0)
        {
            break;
        }
        else
        {
            printf("Invalid choice. Try again.\n");
        }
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

int main(void)
{
    char password[INPUT_SIZE];
    char choice[20];

    unsigned char vek[VEK_SIZE];

    printf("================================\n");
    printf("          VAULTX\n");
    printf("================================\n");

    printf("Enter your master password: ");

    if (!fgets(password, sizeof(password), stdin))
        return 1;

    remove_newline(password);

    if (!unlock_vault("data/vault.dat", password, vek))
    {
        printf("Incorrect password or vault error.\n");
        OPENSSL_cleanse(password, sizeof(password));
        return 1;
    }

    OPENSSL_cleanse(password, sizeof(password));

    printf("\nVault unlocked successfully!\n");

    while (1)
    {
        printf("\n========== VAULTX MAIN MENU ==========\n");
        printf("1. Password Manager\n");
        printf("2. Private File Locker\n");
        printf("3. Secure Notes\n");
        printf("4. Password Generator\n");
        printf("5. Security Centre\n");
        printf("6. Exit\n");
        printf("Enter choice: ");

        if (!fgets(choice, sizeof(choice), stdin))
            break;

        remove_newline(choice);

        if (strcmp(choice, "1")==0) {
            password_manager_menu(vek);
        }
        else if (strcmp(choice, "2") == 0)
        {
            file_locker_menu(vek);
        }
        else if (strcmp(choice, "3") == 0)
        {
            secure_notes_menu(vek);
        }
        else if (strcmp(choice, "4") == 0)
        {
            password_generator_menu();
        }
        else if (strcmp(choice, "5") == 0)
        {
            printf("Security Centre is coming soon.\n");
        }
        else if (strcmp(choice, "6") == 0)
        {
            printf("\nLocking VaultX. Goodbye!\n");
            break;
        }
        else
        {
            printf("Invalid choice. Try again.\n");
        }
    }

    OPENSSL_cleanse(vek, sizeof(vek));

    return 0;
}
