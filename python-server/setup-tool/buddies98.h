/* This PC's own record of who a member put on their Buddy List. See buddies98.c. */
#define BUDDY_NAME 32
#define MAX_BUDDIES 1000
struct buddy { WORD group, number; char name[BUDDY_NAME]; DWORD gone; }; /* gone: the server's list does not have it now */
struct buddies { char path[MAX_PATH + 64]; BOOL open, first; int count; struct buddy row[MAX_BUDDIES]; };
/* Another member signs on: "path" is where their record is kept. */
void buddies_open(struct buddies *b, const char *path);
/* A request about the stored list. "type": 8 add, 9 change, 10 remove, from AOL; 6 the whole list, from the server. */
void buddies_list(struct buddies *b, BYTE type, const BYTE *data, size_t size);
/* "name" in small letters, without spaces. */
BOOL buddies_has(const struct buddies *b, const char *name);
