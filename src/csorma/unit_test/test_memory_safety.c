/*
 * test_memory_safety.c — Tests for memory safety and out of memory handling
 *
 * This test includes csorma.c directly (instead of linking csorma.o), so that
 * calloc() and realloc() can be replaced with versions that fail on purpose.
 *
 * The out of memory tests work like this: run the same function again and
 * again. In the 1st run the 1st allocation fails, in the 2nd run the 2nd
 * allocation fails, and so on, until a run needs no failing allocation.
 *
 * A missing check shows up as a crash. Run with "make asan_all" to also find
 * leaks and use after free.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* the allocation with this number fails. 0 means that nothing fails */
static int fail_at = 0;
static int alloc_count = 0;

static bool alloc_must_fail(void)
{
    alloc_count++;
    return (alloc_count == fail_at);
}

static void *test_calloc(size_t count, size_t size)
{
    if (alloc_must_fail())
    {
        return NULL;
    }
    return calloc(count, size);
}

static void *test_realloc(void *ptr, size_t size)
{
    if (alloc_must_fail())
    {
        return NULL;
    }
    return realloc(ptr, size);
}

/* a real string of this length would need 4 GB of memory */
static bool strlen_is_huge = false;

static size_t test_strlen(const char *text)
{
    if (strlen_is_huge)
    {
        return UINT32_MAX;
    }
    return strlen(text);
}

#define calloc test_calloc
#define realloc test_realloc
#define strlen test_strlen
#include "csorma.c"
#undef calloc
#undef realloc
#undef strlen

#include "test_framework.h"

static void start_failing_at(int number)
{
    fail_at = number;
    alloc_count = 0;
}

static void stop_failing(void)
{
    fail_at = 0;
}

static OrmaDatabase *open_memory_db(void)
{
    const char *dir = ":memory:";
    return OrmaDatabase_init((const uint8_t *)dir, strlen(dir), (const uint8_t *)"", 0);
}

/* ============================================================
 *  String functions
 * ============================================================ */

static bool t_append_string_to_itself(void)
{
    csorma_s *s = csorma_str2_build("0123456789012345678901234567890123456789");
    T_ASSERT_PTR_NOT_NULL(s, "string created");
    s = csorma_str_con2(s, s);
    T_ASSERT_INT_EQ(s->l, 80, "length doubled");
    T_ASSERT_STR_EQ(s->s, "0123456789012345678901234567890123456789"
                          "0123456789012345678901234567890123456789", "text doubled");
    csorma_str_free(s);
    return true;
}

static bool t_too_long_strings_are_rejected(void)
{
    csorma_s *s = csorma_str_build("x", UINT32_MAX);
    T_ASSERT_PTR_NULL(s, "too long for build");

    strlen_is_huge = true;
    s = csorma_str2_build("x");
    strlen_is_huge = false;
    T_ASSERT_PTR_NULL(s, "too long for build2");

    s = csorma_str2_build("abc");
    T_ASSERT_PTR_NOT_NULL(s, "string created");
    s = csorma_str_con(s, "x", UINT32_MAX - 3);
    T_ASSERT_STR_EQ(s->s, "abc", "text unchanged");
    T_ASSERT_INT_EQ(s->l, 3, "length unchanged");
    T_ASSERT(!csorma_str_is_ok(s), "string is marked as incomplete");
    csorma_str_free(s);
    return true;
}

static bool t_failed_append_keeps_old_text(void)
{
    csorma_s *s = csorma_str2_build("abc");
    T_ASSERT_PTR_NOT_NULL(s, "string created");
    start_failing_at(1);
    s = csorma_str_con(s, "def", 3);
    stop_failing();
    T_ASSERT_STR_EQ(s->s, "abc", "old text is still there");
    T_ASSERT(!csorma_str_is_ok(s), "string is marked as incomplete");

    csorma_s *all = csorma_str_con2(NULL, s);
    T_ASSERT(!csorma_str_is_ok(all), "the mark is passed on");
    csorma_str_free(all);
    csorma_str_free(s);
    return true;
}

static bool t_string_out_of_memory(void)
{
    int number = 0;
    do
    {
        number++;
        start_failing_at(number);
        csorma_s *a = csorma_str2_build("abc");
        csorma_s *b = csorma_str_build("def", 3);
        a = csorma_str_con2(a, b);
        a = csorma_str_int32t(a, 12345);
        stop_failing();
        csorma_str_free(a);
        csorma_str_free(b);
    } while (alloc_count >= number);
    T_ASSERT(number > 5, "allocations did fail");
    return true;
}

/* ============================================================
 *  Bindvars and SQL clauses
 * ============================================================ */

static bool t_bindvar_dump_null(void)
{
    bindvar_dump(NULL, 0);
    OrmaBindvars *b = bindvar_init(NULL);
    T_ASSERT_PTR_NOT_NULL(b, "bindvars created");
    bindvar_dump(b, 0);
    bindvar_free(b);
    return true;
}

static bool t_clause_null_pointers(void)
{
    csorma_s *sql = csorma_str2_build("");
    OrmaBindvars *b = bindvar_init(NULL);
    T_ASSERT_PTR_NOT_NULL(sql, "string created");
    T_ASSERT_PTR_NOT_NULL(b, "bindvars created");

    bind_to_set_sql_int(NULL, b, "x=?", 1, BINDVAR_TYPE_Int);
    bind_to_set_sql_int(sql, NULL, "x=?", 1, BINDVAR_TYPE_Int);
    bind_to_set_sql_string(NULL, b, "x=?", csorma_str2_build("v"), BINDVAR_TYPE_String);
    bind_to_set_sql_string(sql, NULL, "x=?", csorma_str2_build("v"), BINDVAR_TYPE_String);
    bind_to_where_sql_int(NULL, b, "x=?", 1, BINDVAR_TYPE_Int, "");
    bind_to_where_sql_int(sql, NULL, "x=?", 1, BINDVAR_TYPE_Int, "");
    bind_to_where_sql_string(NULL, b, "x=?", csorma_str2_build("v"), BINDVAR_TYPE_String, "");
    bind_to_where_sql_string(sql, NULL, "x=?", csorma_str2_build("v"), BINDVAR_TYPE_String, "");
    add_to_where_sql_string(NULL, "x");
    add_to_where_sql_string(sql, NULL);
    add_to_orderby_asc_sql(NULL, "x", true);
    add_to_orderby_asc_sql(sql, NULL, true);

    T_ASSERT_INT_EQ(b->items, 0, "no bindvar added");
    T_ASSERT_INT_EQ(sql->l, 0, "no text added");
    bindvar_free(b);
    csorma_str_free(sql);
    return true;
}

static bool t_clause_out_of_memory(void)
{
    int number = 0;
    bool any_failed = false;
    do
    {
        number++;
        csorma_s *sql = csorma_str2_build("");
        csorma_s *text = csorma_str2_build("some text");
        OrmaBindvars *b = bindvar_init(NULL);
        T_ASSERT_PTR_NOT_NULL(b, "bindvars created");

        start_failing_at(number);
        bind_to_where_sql_int(sql, b, " and a=?", 1, BINDVAR_TYPE_Long, "");
        bind_to_where_sql_string(sql, b, " and b=?", text, BINDVAR_TYPE_String, "");
        stop_failing();

        any_failed = (alloc_count >= number);
        // HINT: whatever failed, the SQL text must be marked then, and only then
        T_ASSERT(csorma_str_is_ok(sql) == !any_failed, "SQL text is marked when something is missing");
        bindvar_free(b);
        csorma_str_free(sql);
    } while (any_failed);
    T_ASSERT(number > 5, "allocations did fail");
    return true;
}

static bool t_bindvar_without_list_out_of_memory(void)
{
    // HINT: without a list a new one is made. here this fails
    csorma_s *text = csorma_str2_build("text");
    start_failing_at(1);
    OrmaBindvars *b = bindvar_add_s(NULL, text); // HINT: this also frees `text`
    stop_failing();
    T_ASSERT_PTR_NULL(b, "no list for a string");

    start_failing_at(1);
    b = bindvar_add_n(NULL, 1, BINDVAR_TYPE_Int);
    stop_failing();
    T_ASSERT_PTR_NULL(b, "no list for a number");
    return true;
}

/* ============================================================
 *  Database functions
 * ============================================================ */

static bool t_database_null_pointers(void)
{
    T_ASSERT_PTR_NULL(OrmaDatabase_init(NULL, 5, (const uint8_t *)"x", 1), "NULL directory");
    T_ASSERT_PTR_NULL(OrmaDatabase_init((const uint8_t *)"x", 1, NULL, 5), "NULL file name");
    T_ASSERT_PTR_NULL(OrmaDatabase_init((const uint8_t *)"x", 1, (const uint8_t *)"y", UINT32_MAX), "too long");
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(NULL, (const uint8_t *)"select 5"), 0, "NULL database");
    T_ASSERT_INT_EQ(OrmaDatabase_key(NULL, (const uint8_t *)"k", 1), CSORMA_GENERIC_RESULT_ERROR, "NULL database");

    OrmaDatabase *o = open_memory_db();
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(o, NULL), 0, "NULL SQL text");
    OrmaDatabase_shutdown(o);
    return true;
}

static bool t_database_out_of_memory(void)
{
    int number = 0;
    do
    {
        number++;
        start_failing_at(number);
        OrmaDatabase *o = open_memory_db();
        OrmaDatabase_do_schema_upgrade(o, 1);
        OrmaDatabase_run_sql_int64(o, (const uint8_t *)"select 5");
        OrmaDatabase_shutdown(o);
        stop_failing();
    } while (alloc_count >= number);
    T_ASSERT(number > 5, "allocations did fail");
    return true;
}

static bool t_shutdown_with_open_statement(void)
{
    const sqlite3_int64 used_before = sqlite3_memory_used();
    OrmaDatabase *o = open_memory_db();
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    sqlite3_stmt *stmt = NULL;
    T_ASSERT_INT_EQ(sqlite3_prepare_v2(o->db, "select 1", -1, &stmt, NULL), SQLITE_OK, "prepare");
    OrmaDatabase_shutdown(o);
    sqlite3_finalize(stmt);
    T_ASSERT_INT_EQ(sqlite3_memory_used(), used_before, "all database memory is freed");
    return true;
}

static bool t_second_open_keeps_mutex_locked(void)
{
    OrmaDatabase *o1 = open_memory_db();
    T_ASSERT_PTR_NOT_NULL(o1, "1st database opened");
    OrmaDatabase_lock_lastrowid_mutex();
    OrmaDatabase *o2 = open_memory_db();
    const int result = pthread_mutex_trylock(&__sorma_global_last_inserted_rowid___mutex);
    OrmaDatabase_unlock_lastrowid_mutex();
    T_ASSERT_PTR_NOT_NULL(o2, "2nd database opened");
    T_ASSERT(result != 0, "mutex is still locked");
    OrmaDatabase_shutdown(o1);
    OrmaDatabase_shutdown(o2);
    return true;
}

int main(void)
{
    /* so that a library allocation at first use is not counted as a leak */
    sqlite3_initialize();

    TEST_SUITE("String functions");
    RUN_TEST(t_append_string_to_itself);
    RUN_TEST(t_too_long_strings_are_rejected);
    RUN_TEST(t_failed_append_keeps_old_text);
    RUN_TEST(t_string_out_of_memory);
    SUITE_END();

    TEST_SUITE("Bindvars and SQL clauses");
    RUN_TEST(t_bindvar_dump_null);
    RUN_TEST(t_clause_null_pointers);
    RUN_TEST(t_clause_out_of_memory);
    RUN_TEST(t_bindvar_without_list_out_of_memory);
    SUITE_END();

    TEST_SUITE("Database functions");
    RUN_TEST(t_database_null_pointers);
    RUN_TEST(t_database_out_of_memory);
    RUN_TEST(t_shutdown_with_open_statement);
    RUN_TEST(t_second_open_keeps_mutex_locked);
    SUITE_END();

    return test_summary("Memory Safety");
}
