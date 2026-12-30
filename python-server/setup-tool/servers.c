/* Several servers in the player's order. AOL can only be pointed at one, so with two or
 * more, the setup program puts a copy of itself in AOL's folder and a "Start AOL"
 * shortcut on the desktop. The copy finds the first server that answers, points AOL at
 * it and starts AOL.
 */

#define SERVERS_FILE "\\aol7servers.txt"
#define STARTER_FILE "\\" STARTER_NAME
#define LANGUAGE_FILE "\\aol7language.txt" /* only there if German was chosen */

/* Reads one address per line; empty lines and lines with # are skipped, repeats left out.
   Returns how many, or -1 if a line is no address or there are too many. */
API int read_servers(const char *text, char list[][16]) {
    char line[64], address[16];
    int count = 0, length, i;
    while (*text) {
        for (length = 0; *text && *text != '\n'; text++) if (length < (int)sizeof line - 1) line[length++] = *text;
        if (*text) text++;
        line[length] = 0;
        for (i = 0; blank(line[i]); i++) {}
        if (!line[i] || line[i] == '#') continue;
        if (!read_address(line, address)) return -1;
        for (i = 0; i < count && lstrcmp(list[i], address); i++) {}
        if (i < count) continue;
        if (count == MAX_SERVERS) return -1;
        lstrcpy(list[count++], address);
    }
    return count;
}

/* The list in a file, or 0 if there is none that can be read. */
API int load_servers(const char *path, char list[][16]) {
    DWORD size;
    BYTE *text;
    int count;
    HANDLE file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    text = read_all(file, &size);
    CloseHandle(file);
    if (!text) return 0;
    count = read_servers((char *)text, list);
    GlobalFree(text);
    return count < 0 ? 0 : count;
}

/* Whether the box for the dial-up sounds is ticked: for a new AOL yes, for one that was set up before as it is now. */
API BOOL wants_sounds(const char *folder) {
    char path[MAX_PATH + 32];
    if (!*folder || lstrlen(folder) > 200) return TRUE;
    join(path, folder, SERVERS_FILE);
    return GetFileAttributes(path) == 0xFFFFFFFF || has_sounds(folder);
}

/* Whether German was chosen for this AOL. */
API BOOL wants_german(const char *folder) {
    char path[MAX_PATH + 32];
    if (!*folder || lstrlen(folder) > 200) return FALSE;
    join(path, folder, LANGUAGE_FILE);
    return GetFileAttributes(path) != 0xFFFFFFFF;
}

/* Keeps the choice for Start AOL. FALSE if that is not possible. */
API BOOL save_language(const char *folder, BOOL german) {
    char path[MAX_PATH + 32];
    if (!*folder || lstrlen(folder) > 200) return !german;
    join(path, folder, LANGUAGE_FILE);
    if (german) return replace(path, "Deutsch\r\n", 9);
    return DeleteFile(path) || GetLastError() == ERROR_FILE_NOT_FOUND;
}

static BOOL save_servers(const char *path, char list[][16], int count) {
    char text[MAX_SERVERS * 18 + 1];
    int i;
    for (text[0] = 0, i = 0; i < count; i++) lstrcat(text, list[i]), lstrcat(text, "\r\n");
    return replace(path, text, lstrlen(text));
}

/* Where AOL's folder keeps the certificate of a server. */
static void cert_path(char *path, const char *folder, const char *address) {
    join(path, folder, "\\");
    lstrcat(path, address);
    lstrcat(path, ".crt");
}

static const GUID SHELL_LINK = {0x00021401, 0, 0, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID AS_SHELL_LINK = {0x000214EE, 0, 0, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID AS_FILE = {0x0000010B, 0, 0, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

API BOOL make_shortcut(const char *path, const char *target, const char *folder, const char *icon) {
    WCHAR wide[MAX_PATH];
    IShellLinkA *link;
    IPersistFile *file;
    BOOL ok = FALSE;
    if (FAILED(CoInitialize(NULL))) return FALSE;
    if (SUCCEEDED(CoCreateInstance(&SHELL_LINK, NULL, CLSCTX_INPROC_SERVER, &AS_SHELL_LINK, (void **)&link))) {
        link->lpVtbl->SetPath(link, target);
        link->lpVtbl->SetWorkingDirectory(link, folder);
        link->lpVtbl->SetIconLocation(link, icon, 0);
        if (SUCCEEDED(link->lpVtbl->QueryInterface(link, &AS_FILE, (void **)&file))) {
            ok = MultiByteToWideChar(CP_ACP, 0, path, -1, wide, MAX_PATH) && SUCCEEDED(file->lpVtbl->Save(file, wide, TRUE));
            file->lpVtbl->Release(file);
        }
        link->lpVtbl->Release(link);
    }
    CoUninitialize();
    return ok;
}

/* Keeps the list in AOL's folder and adds the starter if it is needed: with several servers or
   an encrypted one. No servers removes all of it, certificates too. "program" is the
   file to copy. NULL when done, or what went wrong. */
API const char *set_servers(const char *folder, const char *desktop, const char *program, char list[][16], int count, BOOL encrypted) {
    char old[MAX_SERVERS][16], path[MAX_PATH + 32], starter[MAX_PATH + 32], shortcut[MAX_PATH + 32], icon[MAX_PATH + 32];
    if (lstrlen(folder) > 200 || lstrlen(desktop) > 200) return "The name of a folder is too long.";
    join(path, folder, SERVERS_FILE);
    join(starter, folder, STARTER_FILE);
    join(shortcut, desktop, "\\Start AOL.lnk");
    if (GetFileAttributes(starter) != 0xFFFFFFFF) SetFileAttributes(starter, FILE_ATTRIBUTE_NORMAL); /* copies from a CD are read-only */
    if (!count) {
        int i, known = load_servers(path, old);
        for (i = 0; i < known; i++) cert_path(icon, folder, old[i]), DeleteFile(icon);
    }
    join(icon, folder, "\\aol.exe");
    if (count < 2 && !encrypted) {
        if (GetFileAttributes(starter) != 0xFFFFFFFF) DeleteFile(shortcut); /* only if it is ours */
        DeleteFile(starter);
    }
    if (!count) {
        DeleteFile(path);
        return NULL;
    }
    if (!save_servers(path, list, count)) return "The list of servers cannot be written. Is the disk full?";
    if (count < 2 && !encrypted) return NULL;
    if (lstrcmpi(program, starter) && !CopyFile(program, starter, FALSE)) return "The program that finds a server cannot be copied to AOL's folder.";
    return make_shortcut(shortcut, starter, folder, icon) ? NULL : "The Start AOL shortcut could not be made.";
}
