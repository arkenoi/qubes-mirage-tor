/* A page the peer granted, mapped by us or not: access while it is not
   mapped is a page fault, as on Xen. */
#include <sys/mman.h>
#include <caml/mlvalues.h>
#include <caml/bigarray.h>

value xr_page_mapped(value page, value mapped)
{
  mprotect(Caml_ba_data_val(page), 4096, Bool_val(mapped) ? PROT_READ | PROT_WRITE : PROT_NONE);
  return Val_unit;
}
