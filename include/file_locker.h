
#ifndef FILE_LOCKER_H
#define FILE_LOCKER_H

int import_file(const char *source_path, const unsigned char *vek);

int import_file_prompt(const unsigned char *vek);

int list_files(void);

int export_file(
    const char *stored_name,
    const char *destination_path,
    const unsigned char *vek
);

int delete_stored_file(const char *stored_name);

int select_and_open_file(const unsigned char *vek);

int select_and_export_file(const unsigned char *vek);

int select_and_delete_file(void);

#endif
