#include <unistd.h>

int main() {
    const char *msg = "hello!\n";
    long len = 7;

    __asm__ volatile (
        "syscall"
        :
        : "D"(1),        // rdi = fd (stdout)
          "a"(1),        // rax = syscall number (write)
          "S"(msg),      // rsi = buffer
          "d"(len)       // rdx = length
        : "rcx", "r11"
    );

    return 0;
}
