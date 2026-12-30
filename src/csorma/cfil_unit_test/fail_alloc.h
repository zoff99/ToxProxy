/*
 * fail_alloc.h — let calloc() and realloc() fail on purpose
 *
 * The compiler includes this file first (-include fail_alloc.h). In all csorma
 * code calloc() and realloc() then call the functions below.
 */
#ifndef FAIL_ALLOC_H
#define FAIL_ALLOC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>

/* the allocation with this number fails, counted from now on. the 1st is 1 */
void fail_alloc_start(int number);

/* no more failures. returns true if an allocation did fail */
bool fail_alloc_stop(void);

void *fail_alloc_calloc(size_t count, size_t size);
void *fail_alloc_realloc(void *ptr, size_t size);

#define calloc fail_alloc_calloc
#define realloc fail_alloc_realloc

#endif
