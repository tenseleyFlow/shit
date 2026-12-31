// SPDX-License-Identifier: AGPL-3.0-or-later
// Only the sed -i fixture. Exercise a non-platform temp-file replacement.
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 5 || strcmp(argv[1], "-i") || *argv[2] ||
        strcmp(argv[3], "s/old/new/") || strcmp(argv[4], "b")) return 2;
    char line[16];
    FILE *in = fopen("b", "r");
    if (!in || !fgets(line, sizeof line, in) || strcmp(line, "old\n") || fclose(in)) return 1;
    FILE *out = fopen("edited", "wx");
    if (!out || fputs("new\n", out) == EOF || fclose(out)) return 1;
    return rename("edited", "b") != 0;
}
