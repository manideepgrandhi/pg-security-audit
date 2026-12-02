/* tests/stub_pgaudit.c - an empty library named pgaudit, so a test server can really list pgaudit in
 * shared_preload_libraries. It does nothing. The magic block below is what PostgreSQL checks before it loads a library.
 * Build: gcc -shared -fPIC -DPGV=1700 -o pgaudit.so stub_pgaudit.c   (PGV = major version x 100, default 1700) */
#ifndef PGV
#define PGV 1700
#endif
typedef struct {
    int len; int version; int funcmaxargs; int indexmaxkeys; int namedatalen; int float8byval;
#if PGV >= 1500
    char abi_extra[32];   /* PostgreSQL 15 and later */
#endif
} Magic;
static const Magic magic = { sizeof(Magic), PGV, 100, 32, 64, 1
#if PGV >= 1500
    , "PostgreSQL"
#endif
};
const Magic *Pg_magic_func(void) { return &magic; }
