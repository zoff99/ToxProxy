/*
 * fail_alloc.c — let calloc() and realloc() fail on purpose
 */
#include "fail_alloc.h"

/* use the real functions in this file */
#undef calloc
#undef realloc

/* 0 means that nothing fails. only change it while no other thread is running */
static int fail_at = 0;
static int alloc_count = 0;

void fail_alloc_start(int number)
{
    fail_at = number;
    alloc_count = 0;
}

bool fail_alloc_stop(void)
{
    const bool did_fail = (alloc_count >= fail_at);
    fail_at = 0;
    return did_fail;
}

static bool alloc_must_fail(void)
{
    if (fail_at == 0)
    {
        return false;
    }
    alloc_count++;
    return (alloc_count == fail_at);
}

void *fail_alloc_calloc(size_t count, size_t size)
{
    if (alloc_must_fail())
    {
        return NULL;
    }
    return calloc(count, size);
}

void *fail_alloc_realloc(void *ptr, size_t size)
{
    if (alloc_must_fail())
    {
        return NULL;
    }
    return realloc(ptr, size);
}
