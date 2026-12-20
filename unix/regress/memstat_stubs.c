/* The OCaml 5 runtime's pools in use and their high-water mark, as the
   Xen unikernel reads them (patches/mirage-xen-9.0.1.patch,
   lib/bindings/memstat.c), for the checks of Membudget's kept pools. */
#define CAML_NAME_SPACE
#define CAML_INTERNALS
#include <caml/mlvalues.h>
#include <caml/gc_stats.h>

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
