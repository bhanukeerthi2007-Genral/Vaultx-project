
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <openssl/rand.h>
#include <dirent.h>

#include "../include/file_locker.h"
#include "../include/crypto.h"

#define STORAGE_DIR "data/files/"
#define MAX_PATH_LENGTH 1024

int import_file(const char *source_path,
                const unsigned char *vek)
{
    char output_path[1024];
    char filename[256];
    unsigned char random_id[8];
    const char *name;
    const char *slash;
    const char *backslash;

    if (!source_path || !vek || strlen(source_path) == 0)
        return 0;

    slash = strrchr(source_path, '/');
    backslash = strrchr(source_path, '\\');

    name = slash;
    if (!name || (backslash && backslash > name))
        name = backslash;

    name = name ? name + 1 : source_path;

    if (strlen(name) == 0 || strlen(name) > 200)
        return 0;

    for (size_t i = 0; name[i]; i++)
    {
        if (!isalnum((unsigned char)name[i]) &&
            name[i] != '.' && name[i] != '_' &&
            name[i] != '-')
            return 0;
    }

    if (RAND_bytes(random_id, sizeof(random_id)) != 1)
        return 0;

    snprintf(filename, sizeof(filename),
             "%s_%02x%02x%02x%02x.vaultx",
             name,
             random_id[0], random_id[1],
             random_id[2], random_id[3]);

    snprintf(output_path, sizeof(output_path),
             "%s%s", STORAGE_DIR, filename);

    printf("\nEncrypting: %s\n", name);

    if (!encrypt_file(source_path, output_path, vek))
    {
        printf("Encryption failed!\n");
        return 0;
    }

    printf("File encrypted successfully!\n");
    printf("Stored as: %s\n", filename);
    printf("Original file remains unchanged.\n");

    return 1;
}



int list_files(void)
{
    DIR *directory;
    struct dirent *entry;
    int count = 0;

    directory = opendir(STORAGE_DIR);

    if (directory == NULL)
    {
        printf("Cannot open VaultX storage folder.\n");
        return 0;
    }

    printf("\n========== YOUR ENCRYPTED FILES ==========\n");

    while ((entry = readdir(directory)) != NULL)
    {
        if (entry->d_name[0] == '.')
            continue;

        if (strstr(entry->d_name, ".vaultx") != NULL)
        {
            printf("%d. %s\n", ++count, entry->d_name);
        }
    }

    closedir(directory);

    if (count == 0)
        printf("No encrypted files found.\n");

    printf("Total encrypted files: %d\n", count);

    return 1;
}


int export_file(const char *stored_name,
                const char *destination_path,
                const unsigned char *vek)
{
    char input_path[MAX_PATH_LENGTH];

    if (!stored_name || strchr(stored_name, '/') ||
        strchr(stored_name, '\\') ||
        strstr(stored_name, ".."))
        return 0;

    snprintf(input_path, sizeof(input_path),
             "%s%s", STORAGE_DIR, stored_name);

    printf("Decrypting: %s\n", stored_name);

    if (!decrypt_file(input_path, destination_path, vek)) {
        printf("Decryption failed!\n");
        return 0;
    }

    printf("File restored successfully!\n");
    return 1;
}

int delete_stored_file(const char *stored_name)
{
    char path[MAX_PATH_LENGTH];
    char confirmation[16];

    if (stored_name == NULL ||
        strchr(stored_name, '/') ||
        strchr(stored_name, '\\') ||
        strstr(stored_name, ".."))
    {
        printf("Invalid filename.\n");
        return 0;
    }

    size_t len = strlen(stored_name);

    if (len < 7 ||
        strcmp(stored_name + len - 7, ".vaultx") != 0)
    {
        printf("Invalid VaultX filename.\n");
        return 0;
    }

    int written = snprintf(path, sizeof(path), "%s%s",
                           STORAGE_DIR, stored_name);
                           printf("DEBUG: Deleting path: %s\n", path);

    if (written < 0 || (size_t)written >= sizeof(path))
    {
        printf("File path is too long.\n");
        return 0;
    }

    printf("Delete encrypted file '%s'? Type yes to confirm: ",
           stored_name);

    if (!fgets(confirmation, sizeof(confirmation), stdin))
        return 0;

    if (strcmp(confirmation, "yes\n") != 0 &&
        strcmp(confirmation, "yes\r\n") != 0)
    {
        printf("Deletion cancelled.\n");
        return 0;
    }

    if (remove(path) != 0)
    {
        printf("Could not delete the file.\n");
        return 0;
    }

    printf("Encrypted file deleted successfully.\n");
    return 1;
}
