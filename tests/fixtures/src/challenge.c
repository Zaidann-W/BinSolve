#include <stdio.h>

__attribute__((noinline)) static void greet(const char *input) {
    char buffer[64];
    snprintf(buffer, sizeof(buffer), "%s", input);
    puts(buffer);
}

int main(int argc, char **argv) {
    const char *input = argc > 1 ? argv[1] : "hello from binsolve";
    greet(input);
    return 0;
}
