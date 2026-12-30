/* Lines of a chat room with fonts and colors. See styled98.c. */
#define STYLED_TEXT 200  /* characters in a line */
#define STYLED_SIZE 256  /* a packed line */
#define STYLED_HTML 2600 /* the longest HTML made from one, with its zero */
/* Packs what AOL's field sent. "html" ends in a zero. Returns the number of characters, without the markup. */
int styled_pack(const char *html, BYTE *line);
/* HTML for AOL's window: nothing but the words and the styles. "line" may hold anything. Returns its size. */
int styled_html(const BYTE *line, char *html);
