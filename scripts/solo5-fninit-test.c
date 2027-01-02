/* Does a unikernel's start code get along with the x87 state that Xen gives a
   new vCPU? QEMU's own processor does not notice x87 stack overflows, so this
   runs on the real one: for each state it runs what the image has between
   setting CR4 and loading MXCSR (fninit, or nothing), then `fldl; fstpt` as
   printf does it, with 0.1 and with a number below 2.2e-308. Without fninit,
   4.22 stops at the first; 4.19 only at the second, which hardly any image
   ever prints.
     cc -O1 -o t solo5-fninit-test.c && ./t IMAGE...      exit 1 if one fails */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static sigjmp_buf back;
static void fpe(int sig) { siglongjmp(back, sig); }

/* an FXSAVE image: control word, abridged tag word (a bit for each full register) */
static uint8_t state[512] __attribute__((aligned(16)));
static double in = 0.1, tiny = 5e-324;
static long double out;
static const char *volatile at;

static int run(void (*start)(void), uint8_t tags)
{
	int sig;

	memset(state, 0, sizeof state);
	state[0] = 0x40;                             /* nothing masked */
	state[4] = tags;
	state[24] = 0x80; state[25] = 0x1f;          /* MXCSR as usual: not what this is about */
	if ((sig = sigsetjmp(back, 1))) { __asm__ volatile("fninit"); return sig; }
	__asm__ volatile("fxrstor %0" : : "m"(state));
	start();
	at = "the first load";
	__asm__ volatile("fldl %1; fstpt %0; fwait" : "=m"(out) : "m"(in));
	at = "the load of 5e-324";
	__asm__ volatile("fldl %1; fstpt %0; fwait" : "=m"(out) : "m"(tiny));
	__asm__ volatile("fninit");
	return 0;
}

int main(int argc, char **argv)
{
	static const uint8_t cr4[] = { 0x0f, 0x22, 0xe0 }, mxcsr[] = { 0x0f, 0xae, 0x14, 0x25 }; /* mov %rax,%cr4; ldmxcsr */
	static const struct { const char *name; uint8_t tags; } xen[] = { { "4.19: nothing masked, registers empty", 0 }, { "4.22: nothing masked, registers full", 0xff } };
	uint8_t *code = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int failed = argc < 2;

	if (code == MAP_FAILED) { perror("mmap"); return 1; }
	signal(SIGFPE, fpe);
	for (int i = 1; i < argc; i++) {
		FILE *f = fopen(argv[i], "rb");
		uint8_t *b = 0, *p, *q = 0;
		long n;
		if (!f || fseek(f, 0, SEEK_END) || (n = ftell(f)) <= 0 || !(b = malloc(n))) { perror(argv[i]); return 1; }
		rewind(f);
		if (fread(b, 1, n, f) != (size_t)n) { perror(argv[i]); return 1; }
		fclose(f);
		for (p = b; (p = memmem(p, b + n - p, cr4, sizeof cr4)); p++)
			if ((q = memmem(p + 3, b + n - p - 3 < 20 ? b + n - p - 3 : 20, mxcsr, sizeof mxcsr))) break;
		if (!p) { printf("FAIL %s: no start code found\n", argv[i]); failed = 1; free(b); continue; }
		memcpy(code, p + 3, q - p - 3);
		code[q - p - 3] = 0xc3;                  /* ret */
		for (unsigned s = 0; s < 2; s++) {
			int sig = run((void (*)(void))code, xen[s].tags);
			printf("%s %s, as Xen %s%s%s\n", sig ? "FAIL" : "PASS", argv[i], xen[s].name, sig ? ": #MF at " : "", sig ? at : "");
			failed |= sig != 0;
		}
		free(b);
	}
	return failed;
}
