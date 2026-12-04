
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <shellapi.h>

#include "secure_notes.h"
#include "crypto.h"

#define NOTES_DIR "data/notes/"
#define TEMP_DIR  "data/temp/"

#define MAX_NOTES 200
#define MAX_NAME  100

static int file_exists(const char *path)
{
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES &&
           !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static int prepare_directories(void)
{
    CreateDirectoryA("data", NULL);
    CreateDirectoryA("data/notes", NULL);
    CreateDirectoryA("data/temp", NULL);

    DWORD a = GetFileAttributesA("data/notes");
    DWORD b = GetFileAttributesA("data/temp");

    return a != INVALID_FILE_ATTRIBUTES &&
           (a & FILE_ATTRIBUTE_DIRECTORY) &&
           b != INVALID_FILE_ATTRIBUTES &&
           (b & FILE_ATTRIBUTE_DIRECTORY);
}

static int find_free_id(void)
{
    char path[MAX_PATH];

    for (int id = 1; id <= 9999; id++) {
        snprintf(path, sizeof(path),
                 NOTES_DIR "note_%04d.txt.vaultx", id);

        if (file_exists(path))
            continue;

        snprintf(path, sizeof(path),
                 NOTES_DIR "note_%04d.rtf.vaultx", id);

        if (file_exists(path))
            continue;

        snprintf(path, sizeof(path),
                 TEMP_DIR "edit_%04d.txt", id);

        if (file_exists(path))
            continue;

        snprintf(path, sizeof(path),
                 TEMP_DIR "edit_%04d.rtf", id);

        if (file_exists(path))
            continue;

        return id;
    }

    return 0;
}

static int open_editor(const char *path)
{
    char full_path[MAX_PATH];

    DWORD length = GetFullPathNameA(
        path, MAX_PATH, full_path, NULL
    );

    if (length == 0 || length >= MAX_PATH) {
        printf("Could not resolve file path.\n");
        return 0;
    }

    if (!file_exists(full_path)) {
        printf("File does not exist: %s\n", full_path);
        return 0;
    }

    HINSTANCE result = ShellExecuteA(
        NULL,
        "open",
        full_path,
        NULL,
        NULL,
        SW_SHOWNORMAL
    );

    if ((INT_PTR)result <= 32) {
        printf("Windows could not open the editor.\n");
        printf("Error code: %ld\n", (long)(INT_PTR)result);
        printf("File: %s\n", full_path);
        return 0;
    }

    return 1;
}

static int create_note(const unsigned char *vek)
{
    int type;
    int id;

    char temp[MAX_PATH];
    char stored[MAX_PATH];

    printf("\n1. Plain text note (Notepad)\n");
    printf("2. Rich text note (pictures and formatting)\n");
    printf("Choose format: ");

    if (scanf("%d", &type) != 1) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        printf("Invalid choice.\n");
        return 0;
    }

    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {}

    if (type != 1 && type != 2) {
        printf("Invalid format.\n");
        return 0;
    }

    id = find_free_id();

    if (!id) {
        printf("No available note slots.\n");
        return 0;
    }

    const char *extension = type == 1 ? "txt" : "rtf";

    snprintf(temp, sizeof(temp),
             TEMP_DIR "edit_%04d.%s", id, extension);

    snprintf(stored, sizeof(stored),
             NOTES_DIR "note_%04d.%s.vaultx", id, extension);

    FILE *f = fopen(temp, "wb");

    if (!f) {
        printf("Could not create temporary document.\n");
        printf("Check that data/temp exists and is writable.\n");
        return 0;
    }

    if (type == 2) {
        const char *starter =
            "{\\rtf1\\ansi\\deff0"
            "{\\fonttbl{\\f0 Calibri;}}"
            "\\f0\\fs24 Write your note here.\\par}";

        if (fwrite(starter, 1, strlen(starter), f)
            != strlen(starter)) {
            fclose(f);
            remove(temp);
            printf("Could not prepare rich text document.\n");
            return 0;
        }
    }

    if (fclose(f) != 0) {
        remove(temp);
        printf("Could not save temporary document.\n");
        return 0;
    }

    printf("\nOpening your editor...\n");

    if (!open_editor(temp)) {
        printf("Your temporary document remains at:\n%s\n", temp);
        return 0;
    }

    printf("Save your note using Ctrl+S, then close the editor.\n");
    printf("Return here and press ENTER to encrypt it.\n");

    getchar();

    if (!file_exists(temp)) {
        printf("Temporary document not found.\n");
        return 0;
    }

    if (!encrypt_file(temp, stored, vek)) {
        printf("Encryption failed.\n");
        printf("Your temporary document remains at: %s\n", temp);
        return 0;
    }

    if (remove(temp) != 0) {
        printf("Note encrypted, but temporary plaintext remains:\n%s\n",
               temp);
        return 0;
    }

    printf("Note created and encrypted successfully!\n");
    return 1;
}

static int list_notes(char names[][MAX_NAME])
{
    WIN32_FIND_DATAA data;
    HANDLE search;

    int count = 0;

    search = FindFirstFileA(
        NOTES_DIR "*.vaultx", &data
    );

    if (search == INVALID_HANDLE_VALUE)
        return 0;

    do {
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            if (count < MAX_NOTES) {
                strncpy(names[count], data.cFileName, MAX_NAME - 1);
                names[count][MAX_NAME - 1] = '\0';
                count++;
            }
        }
    } while (FindNextFileA(search, &data));

    FindClose(search);

    return count;
}

static void show_notes(char names[][MAX_NAME], int count)
{
    printf("\n========== YOUR SECURE NOTES ==========\n");

    if (count == 0) {
        printf("No notes found.\n");
        return;
    }

    for (int i = 0; i < count; i++) {
        printf("%d. %s\n", i + 1, names[i]);
    }
}

static void open_note(const char *name, const unsigned char *vek)
{
    char encrypted[MAX_PATH];
    char temp[MAX_PATH];

    int id;
    char extension[8];

    if (strchr(name, '/') || strchr(name, '\\') ||
        strstr(name, "..") || !strstr(name, ".vaultx")) {
        printf("Invalid note filename.\n");
        return;
    }

    if (sscanf(name, "note_%4d.%3[^.].vaultx",
               &id, extension) != 2 ||
        id < 1 ||
        (strcmp(extension, "txt") != 0 &&
         strcmp(extension, "rtf") != 0)) {
        printf("Invalid note filename.\n");
        return;
    }

    snprintf(encrypted, sizeof(encrypted),
             NOTES_DIR "%s", name);

    snprintf(temp, sizeof(temp),
             TEMP_DIR "view_%04d.%s", id, extension);

    if (!file_exists(encrypted)) {
        printf("Encrypted note not found.\n");
        return;
    }

    remove(temp);

    printf("\nDecrypting note...\n");

    if (!decrypt_file(encrypted, temp, vek)) {
        printf("Decryption failed. The note may be damaged.\n");
        return;
    }

    printf("Opening your note...\n");

    if (!open_editor(temp)) {
        printf("Decrypted file remains at: %s\n", temp);
        printf("Remove it manually after safely handling it.\n");
        return;
    }

    printf("Close the editor and press ENTER here.\n");
    getchar();

    if (remove(temp) == 0) {
        printf("Temporary decrypted copy removed.\n");
    } else {
        printf("WARNING: Temporary plaintext remains at:\n%s\n", temp);
    }
}

static void delete_note(char names[][MAX_NAME], int count)
{
    int choice;

    if (count == 0) {
        printf("No notes to delete.\n");
        return;
    }

    show_notes(names, count);

    printf("\nEnter note number to delete: ");

    if (scanf("%d", &choice) != 1) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        printf("Invalid choice.\n");
        return;
    }

    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {}

    if (choice < 1 || choice > count) {
        printf("Invalid note number.\n");
        return;
    }

    char path[MAX_PATH];

    snprintf(path, sizeof(path),
             NOTES_DIR "%s", names[choice - 1]);

    printf("Delete %s? (1 = Yes, 0 = No): ", names[choice - 1]);

    int confirm;

    if (scanf("%d", &confirm) != 1) {
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        printf("Invalid choice.\n");
        return;
    }

    while ((ch = getchar()) != '\n' && ch != EOF) {}

    if (confirm != 1) {
        printf("Deletion cancelled.\n");
        return;
    }

    if (remove(path) == 0)
        printf("Encrypted note deleted successfully.\n");
    else
        printf("Could not delete note.\n");
}

int secure_notes_menu(const unsigned char *vek)
{
    int choice;

    char names[MAX_NOTES][MAX_NAME];

    if (!prepare_directories()) {
        printf("Could not prepare Secure Notes folders.\n");
        return 0;
    }

    while (1) {
        printf("\n========== SECURE NOTES ==========\n");
        printf("1. Create new note\n");
        printf("2. View existing note\n");
        printf("3. Delete individual note\n");
        printf("4. Back to main menu\n");
        printf("Choose: ");

        if (scanf("%d", &choice) != 1) {
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) {}
            printf("Invalid choice.\n");
            continue;
        }

        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}

        if (choice == 1) {
            create_note(vek);
        }
        else if (choice == 2) {
            int count = list_notes(names);

            show_notes(names, count);

            if (count > 0) {
                int selected;

                printf("\nEnter note number to open: ");

                if (scanf("%d", &selected) != 1) {
                    while ((ch = getchar()) != '\n' && ch != EOF) {}
                    printf("Invalid choice.\n");
                    continue;
                }

                while ((ch = getchar()) != '\n' && ch != EOF) {}

                if (selected >= 1 && selected <= count)
                    open_note(names[selected - 1], vek);
                else
                    printf("Invalid note number.\n");
            }
        }
        else if (choice == 3) {
            int count = list_notes(names);
            delete_note(names, count);
        }
        else if (choice == 4) {
            return 1;
        }
        else {
            printf("Invalid choice.\n");
        }
    }
}
