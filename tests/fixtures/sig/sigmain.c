// Links against siglib.lib without debug info: tests/test_sigs.cpp checks that signatures generated from the
// library name its functions in this executable.
#include <stdio.h>
#include <stdlib.h>

int siglib_checksum(const unsigned char* p, int n);
const char* siglib_name(int i);
int siglib_parse(const char* s);
void siglib_fatal(const char* msg);
int siglib_clamp(int v, int lo, int hi);
double siglib_mean(const int* v, int n);
int siglib_table(int k);
char* siglib_dup(const char* s);

int main(int argc, char** argv) {
    int vals[3] = { argc, argc * 2, argc * 3 };
    if (argc > 7) siglib_fatal("too many arguments");
    char* copy = siglib_dup(argc > 1 ? argv[1] : "12");
    int total = siglib_parse(copy) + siglib_clamp(argc, 1, 5) + siglib_table(argc % 5);
    printf("%s %d %f %d\n", siglib_name(argc), total, siglib_mean(vals, 3),
           siglib_checksum((const unsigned char*)copy, 2));
    free(copy);
    return 0;
}
