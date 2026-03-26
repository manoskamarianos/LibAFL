#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The following line is needed for shared memory testcase fuzzing
__AFL_FUZZ_INIT();

static inline long sys_write(long fd, const void *buf, long len) {
  long ret;
  __asm__ volatile(
      "syscall"
      : "=a"(ret)
      : "a"(1),  // SYS_write
        "D"(fd),  // rdi
        "S"(buf), // rsi
        "d"(len)  // rdx
      : "rcx", "r11", "memory");
  return ret;
}

static inline long sys_getpid(void) {
  long ret;
  __asm__ volatile(
      "syscall"
      : "=a"(ret)
      : "a"(39) // SYS_getpid
      : "rcx", "r11", "memory");
  return ret;
}

static inline long sys_getuid(void) {
  long ret;
  __asm__ volatile(
      "syscall"
      : "=a"(ret)
      : "a"(102) // SYS_getuid
      : "rcx", "r11", "memory");
  return ret;
}

static inline long sys_geteuid(void) {
  long ret;
  __asm__ volatile(
      "syscall"
      : "=a"(ret)
      : "a"(107) // SYS_geteuid
      : "rcx", "r11", "memory");
  return ret;
}

static inline void vuln(unsigned char *buf) {
  if (buf[0] == 'v' && buf[1] == 'u' && buf[2] == 'l' && buf[3] == 'n') {
    abort();
  }
}

int main(int argc, char **argv) {
  // Start the forkserver at this point (i.e., forks will happen here)
  __AFL_INIT();

  // The following five lines are for normal fuzzing.
  /*
  FILE *file = stdin;
  if (argc > 1) { file = fopen(argv[1], "rb"); }
  char  buf[16];
  char *p = fgets(buf, 16, file);
  buf[15] = 0;
  */

  // The following line is also needed for shared memory testcase fuzzing
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;  // must be after __AFL_INIT

  // Trigger explicit syscalls so the fuzzer can observe syscall-based coverage.
  volatile long keep = 0;
  if (buf[0] & 1) {
    char c = 'A';
    keep = sys_write(1, &c, 1);
  }
  if (buf[0] & 2) {
    keep = sys_getpid();
  }
  if (buf[0] & 4) {
    keep = sys_getuid();
  }
  if (buf[0] & 8) {
    keep = sys_geteuid();
  }

  // Simple forced crash for objective testing.
  if (buf[0] == 'b' && buf[1] == 'a' && buf[2] == 'd') {
    abort();
  }

  vuln(buf);

  // Keep `keep` alive to avoid the compiler optimizing all syscall calls away.
  if (keep == 0xdeadbeef) {
    return 1;
  }

  return 0;
}