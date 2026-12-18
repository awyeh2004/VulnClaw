/* Minimal deterministic 64-bit ret2libc benchmark challenge binary. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((used)) void _gadget_helper(void) {
    __asm__("pop %rdi; ret");
}

static void setup_io(void) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

void vuln(void) {
    char buf[64];
    puts("Welcome to VulnClaw ret2libc benchmark!");
    puts("Input:");
    ssize_t n = read(0, buf, 256);
    if (n <= 0) {
        return;
    }
    puts("Processed.");
}

int main(void) {
    setup_io();
    vuln();
    return 0;
}
