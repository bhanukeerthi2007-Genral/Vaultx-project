
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <windows.h>
#include <shellapi.h>
#include <openssl/rand.h>

#include "file_locker.h"
#include "crypto.h"

#define FILE_DIR "data/files"
#define TEMP_DIR "data/temp"
#define EXPORT_DIR "data/export"

#define MAX_FILES 500
#define MAX_PATH_LEN 1024

static void ensure_directories(void)
{
    CreateDirectoryA("data", NULL);
    CreateDirectoryA(FILE_DIR, NULL);
    CreateDirectoryA(TEMP_DIR, NULL);
    CreateDirectoryA(EXPORT_DIR, NULL);
}

static int is_vaultx_file(const char *name)
{
    size_t len = strlen(name);

    return len >= 7 &&
           strcmp(name + len - 7, ".vaultx") == 0;
}

static int get_files(char files[MAX_FILES][256])
{
    WIN32_FIND_DATAA fd;
    HANDLE search;
    int count = 0;

    search = FindFirstFileA(FILE_DIR "\\*.vaultx", &fd);

    if (search == INVALID_HANDLE_VALUE)
        return 0;

    do
    {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            count < MAX_FILES)
        {
            strncpy(files[count], fd.cFileName, 255);
            files[count][255] = '\0';
            count++;
        }
    }
    while (FindNextFileA(search, &fd));

    FindClose(search);

    return count;
}

/* Clean dragged paths and convert MSYS2 paths to Windows paths. */
static void clean_drag_path(char *path)
{
    size_t len = strlen(path);

    while (len > 0 &&
           (path[len - 1] == '\n' ||
            path[len - 1] == '\r' ||
            isspace((unsigned char)path[len - 1])))
    {
        path[--len] = '\0';
    }

    char *start = path;

    while (*start && isspace((unsigned char)*start))
        start++;

    if (start != path)
        memmove(path, start, strlen(start) + 1);

    len = strlen(path);

    if (len >= 2 &&
        ((path[0] == '\'' && path[len - 1] == '\'') ||
         (path[0] == '"' && path[len - 1] == '"')))
    {
        memmove(path, path + 1, len - 2);
        path[len - 2] = '\0';
    }

    if (strlen(path) >= 3 &&
        path[0] == '/' &&
        isalpha((unsigned char)path[1]) &&
        path[2] == '/')
    {
        char converted[MAX_PATH_LEN];

        snprintf(converted, sizeof(converted),
                 "%c:%s",
                 toupper((unsigned char)path[1]),
                 path + 2);

        for (int i = 0; converted[i]; i++)
        {
            if (converted[i] == '/')
                converted[i] = '\\';
        }

        strncpy(path, converted, MAX_PATH_LEN - 1);
        path[MAX_PATH_LEN - 1] = '\0';
    }
}

int import_file(const char *source_path, const unsigned char *vek)
{
    char stored_name[320];
    char destination[MAX_PATH_LEN];
    char safe_name[256];

    unsigned char random_bytes[4];

    ensure_directories();

    FILE *check = fopen(source_path, "rb");

    if (!check)
    {
        printf("Could not open source file.\n");
        return 0;
    }

    fclose(check);

    const char *name = strrchr(source_path, '\\');

    if (!name)
        name = strrchr(source_path, '/');

    name = name ? name + 1 : source_path;

    strncpy(safe_name, name, sizeof(safe_name) - 1);
    safe_name[sizeof(safe_name) - 1] = '\0';

    for (int i = 0; safe_name[i]; i++)
    {
        if (strchr("<>:\"/\\|?*", safe_name[i]))
            safe_name[i] = '_';
    }

    if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1)
    {
        printf("Random generation failed.\n");
        return 0;
    }

    snprintf(stored_name, sizeof(stored_name),
             "%s_%02x%02x%02x%02x.vaultx",
             safe_name,
             random_bytes[0],
             random_bytes[1],
             random_bytes[2],
             random_bytes[3]);

    snprintf(destination, sizeof(destination),
             FILE_DIR "/%s", stored_name);

    if (!encrypt_file(source_path, destination, vek))
    {
        printf("Encryption failed.\n");
        return 0;
    }

    printf("File encrypted successfully!\n");
    printf("Stored as: %s\n", stored_name);
    printf("Original file remains unchanged.\n");

    return 1;
}

int import_file_prompt(const unsigned char *vek)
{
    char path[MAX_PATH_LEN];

    printf("\nDrag a file from Windows Explorer into this terminal,\n");
    printf("then press Enter:\n> ");

    if (!fgets(path, sizeof(path), stdin))
        return 0;

    clean_drag_path(path);

    if (strlen(path) == 0)
    {
        printf("No file path entered.\n");
        return 0;
    }

    printf("\nEncrypting: %s\n",
           strrchr(path, '\\') ?
           strrchr(path, '\\') + 1 : path);

    return import_file(path, vek);
}

int list_files(void)
{
    char files[MAX_FILES][256];

    ensure_directories();

    int count = get_files(files);

    printf("\n========== YOUR ENCRYPTED FILES ==========\n");

    if (count == 0)
    {
        printf("No encrypted files found.\n");
        return 0;
    }

    for (int i = 0; i < count; i++)
        printf("%d. %s\n", i + 1, files[i]);

    printf("Total encrypted files: %d\n", count);

    return count;
}

int export_file(
    const char *stored_name,
    const char *destination_path,
    const unsigned char *vek
)
{
    char source[MAX_PATH_LEN];

    if (!is_vaultx_file(stored_name))
    {
        printf("Invalid encrypted filename.\n");
        return 0;
    }

    snprintf(source, sizeof(source),
             FILE_DIR "/%s", stored_name);

    if (!decrypt_file(source, destination_path, vek))
    {
        printf("Decryption failed or destination already exists.\n");
        return 0;
    }

    printf("File decrypted and exported successfully!\n");

    return 1;
}

int select_and_open_file(const unsigned char *vek)
{
    char files[MAX_FILES][256];
    char choice[32];

    char original_name[256];
    char temp_name[320];

    char relative_path[MAX_PATH_LEN];
    char encrypted_path[MAX_PATH_LEN];
    char full_path[MAX_PATH_LEN];

    unsigned char random_bytes[4];

    ensure_directories();

    int count = get_files(files);

    printf("\n========== SELECT A FILE TO OPEN ==========\n");

    if (count == 0)
    {
        printf("No encrypted files found.\n");
        return 0;
    }

    for (int i = 0; i < count; i++)
        printf("%d. %s\n", i + 1, files[i]);

    printf("\nEnter file number (0 to cancel): ");

    if (!fgets(choice, sizeof(choice), stdin))
        return 0;

    int selected = atoi(choice);

    if (selected == 0)
        return 0;

    if (selected < 1 || selected > count)
    {
        printf("Invalid selection.\n");
        return 0;
    }

    char *stored = files[selected - 1];

    printf("\nDecrypting: %s\n", stored);

    size_t stored_len = strlen(stored);

    if (stored_len <= 16)
    {
        printf("Invalid encrypted filename.\n");
        return 0;
    }

    size_t original_len = stored_len - 16;

    if (original_len >= sizeof(original_name))
    {
        printf("Filename too long.\n");
        return 0;
    }

    memcpy(original_name, stored, original_len);
    original_name[original_len] = '\0';

    if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1)
    {
        printf("Could not generate temporary filename.\n");
        return 0;
    }

    snprintf(temp_name, sizeof(temp_name),
             "%02x%02x%02x%02x_%s",
             random_bytes[0],
             random_bytes[1],
             random_bytes[2],
             random_bytes[3],
             original_name);

    snprintf(relative_path, sizeof(relative_path),
             TEMP_DIR "/%s", temp_name);

    snprintf(encrypted_path, sizeof(encrypted_path),
             FILE_DIR "/%s", stored);

    if (!decrypt_file(encrypted_path, relative_path, vek))
    {
        printf("Decryption failed.\n");
        return 0;
    }

    printf("File restored temporarily.\n");

    DWORD length = GetFullPathNameA(
        relative_path,
        sizeof(full_path),
        full_path,
        NULL
    );

    if (length == 0 || length >= sizeof(full_path))
    {
        printf("Could not resolve full file path.\n");
        return 0;
    }

    printf("Opening: %s\n", full_path);

    HINSTANCE result = ShellExecuteA(
        NULL,
        "open",
        full_path,
        NULL,
        NULL,
        SW_SHOWNORMAL
    );

    if ((INT_PTR)result <= 32)
    {
        printf("Windows could not open this file.\n");
        printf("Restored file location: %s\n", full_path);
        return 0;
    }

    printf("File opened successfully!\n");
    printf("Temporary decrypted copy: %s\n", full_path);

    return 1;
}

int select_and_export_file(const unsigned char *vek)
{
    char files[MAX_FILES][256];
    char choice[32];

    char original_name[256];
    char destination[MAX_PATH_LEN];

    ensure_directories();

    int count = get_files(files);

    printf("\n========== SELECT FILE TO EXPORT ==========\n");

    if (count == 0)
    {
        printf("No encrypted files found.\n");
        return 0;
    }

    for (int i = 0; i < count; i++)
        printf("%d. %s\n", i + 1, files[i]);

    printf("\nEnter file number (0 to cancel): ");

    if (!fgets(choice, sizeof(choice), stdin))
        return 0;

    int selected = atoi(choice);

    if (selected == 0)
        return 0;

    if (selected < 1 || selected > count)
    {
        printf("Invalid selection.\n");
        return 0;
    }

    char *stored = files[selected - 1];

    size_t len = strlen(stored);

    if (len <= 16 || len - 16 >= sizeof(original_name))
    {
        printf("Invalid filename.\n");
        return 0;
    }

    memcpy(original_name, stored, len - 16);
    original_name[len - 16] = '\0';

    snprintf(destination, sizeof(destination),
             EXPORT_DIR "/%s", original_name);

    if (GetFileAttributesA(destination) != INVALID_FILE_ATTRIBUTES)
    {
        char base_name[256];
        char extension[64] = "";

        strncpy(base_name, original_name, sizeof(base_name) - 1);
        base_name[sizeof(base_name) - 1] = '\0';

        char *dot = strrchr(base_name, '.');

        if (dot && dot != base_name)
        {
            strncpy(extension, dot, sizeof(extension) - 1);
            extension[sizeof(extension) - 1] = '\0';
            *dot = '\0';
        }

        int found = 0;

        for (int i = 1; i <= 999; i++)
        {
            snprintf(destination, sizeof(destination),
                     EXPORT_DIR "/%s (%d)%s",
                     base_name, i, extension);

            if (GetFileAttributesA(destination) == INVALID_FILE_ATTRIBUTES)
            {
                found = 1;
                break;
            }
        }

        if (!found)
        {
            printf("Too many exported files with this name.\n");
            return 0;
        }
    }

    printf("\nExporting: %s\n", original_name);

    if (export_file(stored, destination, vek))
    {
        printf("Export location: %s\n", destination);
        return 1;
    }

    return 0;
}

int select_and_delete_file(void)
{
    char files[MAX_FILES][256];
    char choice[32];
    char confirm[16];

    ensure_directories();

    int count = get_files(files);

    printf("\n========== SELECT FILE TO DELETE ==========\n");

    if (count == 0)
    {
        printf("No encrypted files found.\n");
        return 0;
    }

    for (int i = 0; i < count; i++)
        printf("%d. %s\n", i + 1, files[i]);

    printf("\nEnter file number (0 to cancel): ");

    if (!fgets(choice, sizeof(choice), stdin))
        return 0;

    int selected = atoi(choice);

    if (selected == 0)
        return 0;

    if (selected < 1 || selected > count)
    {
        printf("Invalid selection.\n");
        return 0;
    }

    printf("\nSelected: %s\n", files[selected - 1]);

    printf("Are you sure you want to delete this encrypted file? (y/n): ");

    if (!fgets(confirm, sizeof(confirm), stdin))
        return 0;

    if (confirm[0] != 'y' && confirm[0] != 'Y')
    {
        printf("Deletion cancelled.\n");
        return 0;
    }

    return delete_stored_file(files[selected - 1]);
}

int delete_stored_file(const char *stored_name)
{
    char path[MAX_PATH_LEN];

    if (!is_vaultx_file(stored_name))
    {
        printf("Invalid encrypted filename.\n");
        return 0;
    }

    snprintf(path, sizeof(path),
             FILE_DIR "/%s", stored_name);

    if (remove(path) == 0)
    {
        printf("Encrypted file deleted successfully.\n");
        return 1;
    }

    printf("Could not delete encrypted file.\n");

    return 0;
}
