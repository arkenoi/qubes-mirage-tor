/* caml_get_monotonic_time for the library checks: a clock the checks set. */
#include <stdint.h>
#include <caml/mlvalues.h>
#include <caml/alloc.h>

static int64_t fake_now = 0;

value caml_get_monotonic_time(value unit)
{
  (void)unit;
  return caml_copy_int64(fake_now);
}

value xr_fakeclock_set(value ns)
{
  fake_now = Int64_val(ns);
  return Val_unit;
}
