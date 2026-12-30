/*
 * canary.c — a small program with memory bugs on purpose
 *
 * It shows that Fil-C really is active. If Fil-C does not stop this program
 * then the results of all other tests mean nothing, and the whole run fails.
 *
 * usage: ./canary none        no bug, must end normally
 *        ./canary overflow    writes 1 byte after the end of a buffer
 *        ./canary use_after_free    reads memory that was already freed
 *
 * DO NOT FIX THE BUGS IN THIS FILE
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 16

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        printf("CANARY: need the name of the bug\n");
        return 1;
    }

    // HINT: "volatile" stops the compiler from removing the bugs
    volatile char *buffer = calloc(1, BUFFER_SIZE);
    if (buffer == NULL)
    {
        printf("CANARY: out of memory\n");
        return 1;
    }

    if (strcmp(argv[1], "overflow") == 0)
    {
        buffer[BUFFER_SIZE] = 1; // BUG on purpose
    }

    free((void *)buffer);

    if (strcmp(argv[1], "use_after_free") == 0)
    {
        printf("CANARY: %d\n", buffer[0]); // BUG on purpose
    }

    printf("CANARY: reached the end of the program\n");
    return 0;
}
