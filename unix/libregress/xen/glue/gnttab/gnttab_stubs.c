/* mirage-xen's grant-table externals, for the library checks only. */
#include <caml/mlvalues.h>
#include <caml/alloc.h>
#include <caml/fail.h>

static long granted = 0, ended = 0;

value mirage_xen_gnttab_get_nr_entries(value unit) { (void)unit; return Val_int(16); }
value mirage_xen_gnttab_get_nr_reserved(value unit) { (void)unit; return Val_int(8); }

value mirage_xen_gnttab_grant_access(value ref, value page, value domid, value writable)
{
  (void)ref; (void)page; (void)domid; (void)writable;
  granted++;
  return Val_unit;
}

value mirage_xen_gnttab_end_access(value ref)
{
  (void)ref;
  ended++;
  return Val_true;
}

value mirage_xen_gnttab_map(value u, value ref, value domid, value writable)
{
  (void)u; (void)ref; (void)domid; (void)writable;
  caml_failwith("xr_gnttab: no mapping here");
}

value mirage_xen_gnttab_mapv(value u, value refs, value writable)
{
  (void)u; (void)refs; (void)writable;
  caml_failwith("xr_gnttab: no mapping here");
}

value mirage_xen_gnttab_unmap(value u, value h)
{
  (void)u; (void)h;
  caml_failwith("xr_gnttab: no mapping here");
}

value mirage_xen_gnttab_copy_native(value a, value b, value c, value d, value e, value f, value g)
{
  (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
  caml_failwith("xr_gnttab: no copy here");
}

value mirage_xen_gnttab_copy_bytecode(value *argv, int argn)
{
  (void)argv; (void)argn;
  caml_failwith("xr_gnttab: no copy here");
}

value xr_gnttab_granted(value unit) { (void)unit; return Val_long(granted); }
value xr_gnttab_ended(value unit) { (void)unit; return Val_long(ended); }
