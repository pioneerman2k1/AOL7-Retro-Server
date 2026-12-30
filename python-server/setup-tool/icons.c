/* AOL's own shortcuts start AOL without this program, so without encryption. While "Start AOL" is
 * needed they are kept in AOL's folder, and "Start AOL" takes their place on the desktop, in the
 * Start menu and in Quick Launch. AOL's icon beside the clock can only start AOL itself, so the
 * shortcut that brings it at every start of Windows is only kept. So are the desktop icons with which
 * Windows 98 offers to install an old AOL: they are easily confused. Undo puts all of them back.
 */

#define KEPT_FOLDER "\\aol7icons"
#define OFFER "\\Online Services\\AOL\\AOLSETUP.EXE" /* Windows 98's own */
#define MAX_KEPT 100
#define MAX_DEPTH 8

/* What a shortcut opens. FALSE if it is no shortcut to a file. */
API BOOL shortcut_target(const char *path, char *target) {
    WCHAR wide[MAX_PATH];
    IShellLinkA *link;
    IPersistFile *file;
    BOOL ok = FALSE;
    *target = 0;
    if (FAILED(CoInitialize(NULL))) return FALSE;
    if (SUCCEEDED(CoCreateInstance(&SHELL_LINK, NULL, CLSCTX_INPROC_SERVER, &AS_SHELL_LINK, (void **)&link))) {
        if (SUCCEEDED(link->lpVtbl->QueryInterface(link, &AS_FILE, (void **)&file))) {
            ok = MultiByteToWideChar(CP_ACP, 0, path, -1, wide, MAX_PATH) && SUCCEEDED(file->lpVtbl->Load(file, wide, STGM_READ))
                && SUCCEEDED(link->lpVtbl->GetPath(link, target, MAX_PATH, NULL, 0)) && *target;
            file->lpVtbl->Release(file);
        }
        link->lpVtbl->Release(link);
    }
    CoUninitialize();
    return ok;
}

/* Whether a shortcut opens this file in AOL's folder. A path can be written in a long and a short way. */
static BOOL opens(const char *shortcut, const char *folder, const char *name) {
    char target[MAX_PATH], wanted[MAX_PATH + 32], a[MAX_PATH], b[MAX_PATH];
    if (!shortcut_target(shortcut, target)) return FALSE;
    join(wanted, folder, name);
    if (!lstrcmpi(target, wanted)) return TRUE;
    return GetShortPathName(target, a, MAX_PATH) && GetShortPathName(wanted, b, MAX_PATH) && !lstrcmpi(a, b);
}

/* Whether a shortcut opens the AOL installer of Windows 98. */
static BOOL is_offer(const char *shortcut) {
    char target[MAX_PATH];
    int extra = shortcut_target(shortcut, target) ? lstrlen(target) - (int)(sizeof OFFER - 1) : -1;
    return extra >= 0 && !lstrcmpi(target + extra, OFFER);
}

/* The names of a kept shortcut and of the text file that says where it was. */
static void kept_names(const char *folder, int number, char *link, char *note) {
    wsprintf(link, "%s" KEPT_FOLDER "\\%d.lnk", folder, number);
    wsprintf(note, "%s" KEPT_FOLDER "\\%d.txt", folder, number);
}

/* "Start AOL" in the same folder as this shortcut. */
static void beside(char *path, const char *shortcut) {
    char *p, *name = path;
    lstrcpy(path, shortcut);
    for (p = path; *p; p = CharNext(p)) if (*p == '\\') name = p + 1;
    lstrcpy(name, "Start AOL.lnk");
}

/* Keeps one shortcut. The note comes first, so an interruption loses nothing. */
static BOOL keep_shortcut(const char *folder, const char *path) {
    char link[MAX_PATH + 32], note[MAX_PATH + 32];
    int number = 0;
    join(link, folder, KEPT_FOLDER);
    CreateDirectory(link, NULL);
    do {
        if (++number > MAX_KEPT) return FALSE;
        kept_names(folder, number, link, note);
    } while (GetFileAttributes(link) != 0xFFFFFFFF || GetFileAttributes(note) != 0xFFFFFFFF);
    if (!replace(note, path, lstrlen(path))) return FALSE;
    if (CopyFile(path, link, TRUE)) {
        SetFileAttributes(path, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFile(path)) return TRUE;
        SetFileAttributes(link, FILE_ATTRIBUTE_NORMAL);
        DeleteFile(link);
    }
    DeleteFile(note);
    return FALSE;
}

/* Replaces AOL's shortcuts in a folder: the desktop or Quick Launch, or with "deep" a menu with that many folders in
   each other. FALSE if one could not be replaced. */
API BOOL replace_shortcuts(const char *folder, const char *place, int deep) {
    char path[MAX_PATH + 32], start[MAX_PATH + 32], starter[MAX_PATH + 32], icon[MAX_PATH + 32];
    WIN32_FIND_DATA found;
    HANDLE search;
    BOOL ok = TRUE, only_kept;
    int length = lstrlen(place);
    if (!length || length > MAX_PATH - 8 || lstrlen(folder) > 200) return TRUE;
    join(path, place, "\\*");
    if ((search = FindFirstFile(path, &found)) == INVALID_HANDLE_VALUE) return TRUE;
    do {
        int size = lstrlen(found.cFileName);
        if (length + 1 + size >= MAX_PATH - 14) continue; /* room for Start AOL.lnk */
        wsprintf(path, "%s\\%s", place, found.cFileName);
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (found.cFileName[0] != '.' && deep > 0 && !(found.dwFileAttributes & 0x400) /* a link to another folder */
                && !replace_shortcuts(folder, path, deep - 1)) ok = FALSE;
            continue;
        }
        if (size < 5 || lstrcmpi(found.cFileName + size - 4, ".lnk")) continue;
        only_kept = opens(path, folder, "\\aoltray.exe") || (!deep && is_offer(path));
        if (!only_kept && !opens(path, folder, "\\aol.exe")) continue;
        beside(start, path);
        join(starter, folder, STARTER_FILE);
        join(icon, folder, "\\aol.exe");
        if (!only_kept && (GetFileAttributes(start) == 0xFFFFFFFF || opens(start, folder, STARTER_FILE))
            && !make_shortcut(start, starter, folder, icon)) ok = FALSE; /* so AOL's own stays */
        else if (!keep_shortcut(folder, path)) ok = FALSE;
    } while (FindNextFile(search, &found));
    FindClose(search);
    return ok;
}

/* Puts AOL's shortcuts back where they were. FALSE if one could not be: it stays in AOL's folder. */
API BOOL restore_shortcuts(const char *folder) {
    char link[MAX_PATH + 32], note[MAX_PATH + 32], start[MAX_PATH + 32], path[MAX_PATH];
    BOOL ok = TRUE;
    DWORD size;
    BYTE *text;
    int number;
    if (lstrlen(folder) > 200) return TRUE;
    for (number = 1; number <= MAX_KEPT; number++) {
        HANDLE file;
        kept_names(folder, number, link, note);
        if ((file = CreateFile(note, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) == INVALID_HANDLE_VALUE) continue;
        text = read_all(file, &size);
        CloseHandle(file);
        *path = 0;
        if (text && size < MAX_PATH - 14) lstrcpy(path, (char *)text);
        if (text) GlobalFree(text);
        if (GetFileAttributes(link) != 0xFFFFFFFF) {
            if (!*path || (GetFileAttributes(path) == 0xFFFFFFFF && !CopyFile(link, path, TRUE))) {
                ok = FALSE;
                continue;
            }
            SetFileAttributes(link, FILE_ATTRIBUTE_NORMAL);
            DeleteFile(link);
        }
        DeleteFile(note);
        if (!*path) continue;
        beside(start, path);
        if (opens(start, folder, STARTER_FILE)) DeleteFile(start);
    }
    join(path, folder, KEPT_FOLDER);
    RemoveDirectory(path); /* only if it is empty */
    return ok;
}
