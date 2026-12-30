/* The two memory readings the Xen unikernel gets from its patched
   mirage-xen (patches/mirage-xen-9.0.1.patch, lib/bindings/memstat.c),
   the same C: dlmalloc's footprint (ocaml-solo5's nolibc), and the OCaml
   5 runtime's pools in use and their high-water mark. */
#define CAML_NAME_SPACE
#define CAML_INTERNALS
#include <stddef.h>
#include <caml/mlvalues.h>
#include <caml/gc_stats.h>

extern size_t malloc_footprint(void);

CAMLprim value mirage_memory_get_footprint_words(value v_unit)
{
    return Val_long(malloc_footprint() / sizeof(value));
}

CAMLprim value mirage_memory_get_pool_words(value v_unit)
{
    struct gc_stats s;
    caml_compute_gc_stats(&s);
    return Val_long(s.heap_stats.pool_words);
}

CAMLprim value mirage_memory_get_pool_max_words(value v_unit)
{
    struct gc_stats s;
    caml_compute_gc_stats(&s);
    return Val_long(s.heap_stats.pool_max_words);
}
