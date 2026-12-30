/* Finds instant messages in the network inside AOL's connection. See im98.c. */
#define IM_ROOM 8000 /* the server takes no longer ones */
#define IM_NAME 32
struct im { BYTE cookie[8], channel[2]; char name[IM_NAME]; BYTE text[IM_ROOM]; size_t size; }; /* name: the other person */
#define AWAY_ROOM 4096 /* the server keeps no more */
#define AWAY_CHANNEL "AW" /* an away message that was asked for; "cookie" is the number of the request and four zeros */
struct talk;
/* "leaving" is called with each message from AOL, before its last piece is passed on. FALSE from it ends the connection. */
/* "listed" is called with each request about the stored Buddy List: see buddies98.h. */
struct talk *talk_new(BOOL (*leaving)(void *owner, struct im *im), void (*listed)(void *owner, BYTE type, const BYTE *data, size_t size), void *owner);
void talk_end(struct talk *t);
/* What this member's away message says, or NULL. */
const BYTE *talk_away(const struct talk *t, size_t *size);
/* Is this what AOL answers by itself while somebody is away? */
BOOL im_automatic(const struct im *im);
/* Puts a general sentence in place of its words. */
void im_hide(struct im *im);
/* A message that was opened; its place in the traffic comes next. */
BOOL talk_arrived(struct talk *t, const struct im *im);
/* The fields of a "yc" request, changed in place: words from AOL are blanked, words for AOL filled in. */
BOOL talk_packets(struct talk *t, BYTE *data, size_t size, BOOL from_aol);
