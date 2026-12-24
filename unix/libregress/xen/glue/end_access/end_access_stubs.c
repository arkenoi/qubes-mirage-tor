/* mirage-xen's gnttab_end_access, the C itself, for the library checks:
   scripts/vendor-xenlibs.sh cuts it out of gnttab.c into end_access_cut.h
   and builds this file with it (gen/end_access). The peer of the one grant
   here changes its flags between the look at them and the exchange, as Xen
   does when it maps or copies the page just then. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <caml/mlvalues.h>
#include <caml/alloc.h>
#include <caml/memory.h>

/* from Xen's public/grant_table.h */
#define GTF_permit_access 1
#define GTF_readonly 4
#define GTF_reading 8
#define GTF_writing 16
typedef uint32_t grant_ref_t;

#define GNTTAB_NR_RESERVED_ENTRIES 8
#define NR_GRANT_TABLE_ENTRIES 16
#define DPRINTF(level, ...)

static struct { uint16_t flags; } gnttab_table[NR_GRANT_TABLE_ENTRIES];

/* What the peer does before each exchange. It is done with the page after
   GIVES_UP of them, so that a loop that waits for it ends here too. */
enum { IDLE, READS, WRITES, FLICKERS };
#define GIVES_UP 1000000L
static int peer;
static long exchanges;

static uint16_t atomic_sync_cmpxchgw(volatile uint16_t *ptr, uint16_t expected, uint16_t desired)
{
    uint16_t prev;

    if (++exchanges > GIVES_UP)
        *ptr = expected;
    else if (peer == READS)
        *ptr |= GTF_reading;
    else if (peer == WRITES)
        *ptr |= GTF_reading | GTF_writing;
    else if (peer == FLICKERS)
        *ptr = expected ^ GTF_readonly;
    prev = *ptr;
    if (prev == expected)
        *ptr = desired;
    return prev;
}

#include "end_access_cut.h"

/* peer, flags -> ended, flags then, exchanges */
value xr_end_access(value v_peer, value v_flags)
{
    CAMLparam2(v_peer, v_flags);
    CAMLlocal1(r);
    bool ended;

    peer = Int_val(v_peer);
    exchanges = 0;
    gnttab_table[9].flags = Int_val(v_flags);
    ended = gnttab_end_access(9);
    r = caml_alloc_tuple(3);
    Store_field(r, 0, Val_bool(ended));
    Store_field(r, 1, Val_int(gnttab_table[9].flags));
    Store_field(r, 2, Val_long(exchanges));
    CAMLreturn(r);
}
