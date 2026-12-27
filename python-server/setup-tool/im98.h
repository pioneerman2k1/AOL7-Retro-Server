/* Finds instant messages in the network inside AOL's connection. See im98.c. */
#define IM_ROOM 8000 /* the server takes no longer ones */
#define IM_NAME 32
struct im { BYTE cookie[8], channel[2]; char name[IM_NAME]; BYTE text[IM_ROOM]; size_t size; }; /* name: the other person */
struct talk;
/* "leaving" is called with each message from AOL, before its last piece is passed on. FALSE from it ends the connection. */
struct talk *talk_new(BOOL (*leaving)(void *owner, const struct im *im), void *owner);
void talk_end(struct talk *t);
/* A message that was opened; its place in the traffic comes next. */
BOOL talk_arrived(struct talk *t, const struct im *im);
/* The fields of a "yc" request, changed in place: words from AOL are blanked, words for AOL filled in. */
BOOL talk_packets(struct talk *t, BYTE *data, size_t size, BOOL from_aol);
