/*
 * test_rare_paths.c — Tests for code paths that are used rarely
 *
 * The other tests did not reach these lines in csorma.c and logger.c
 */
#include "csorma.h"
#include "logger.h"
#include "test_framework.h"

#include <unistd.h>

#define BIG_NUMBER 5000000000LL /* does not fit into 32 bits */
#define LOG_FILE "/tmp/_csorma_rare_paths.log"
#define BUSY_DB_DIR "/tmp/"
#define BUSY_DB_NAME "_csorma_rare_paths.db"

static OrmaDatabase *open_db(const char *dir, const char *name)
{
    return OrmaDatabase_init((const uint8_t *)dir, strlen(dir), (const uint8_t *)name, strlen(name));
}

/* ============================================================
 *  Read what the logger writes to stderr
 * ============================================================ */

static char log_text[4000];
static int real_stderr = -1;

static bool start_reading_log(void)
{
    fflush(stderr);
    real_stderr = dup(STDERR_FILENO);
    if (real_stderr < 0)
    {
        return false;
    }
    return (freopen(LOG_FILE, "w", stderr) != NULL);
}

/* the text is in `log_text` after this */
static void stop_reading_log(void)
{
    fflush(stderr);
    dup2(real_stderr, STDERR_FILENO);
    close(real_stderr);

    memset(log_text, 0, sizeof(log_text));
    FILE *file = fopen(LOG_FILE, "rb");
    if (file != NULL)
    {
        const size_t length = fread(log_text, 1, sizeof(log_text) - 1, file);
        log_text[length] = '\0';
        fclose(file);
    }
    remove(LOG_FILE);
}

static bool t_logger_null_pointers(void)
{
    T_ASSERT(start_reading_log(), "log file opened");
    csorma_logger_write(CSORMA_LOGGER_LEVEL_ERROR, NULL, 123, NULL, NULL);
    stop_reading_log();
    T_ASSERT(strstr(log_text, "<unknown>:123(<unknown>): (null format)") != NULL, "log text");
    return true;
}

static bool t_bindvar_dump(void)
{
    OrmaBindvars *b = bindvar_add_n(NULL, 42, BINDVAR_TYPE_Int);
    b = bindvar_add_s(b, csb("some text"));
    T_ASSERT_PTR_NOT_NULL(b, "bindvars created");
    T_ASSERT_INT_EQ(b->items, 2, "2 bindvars");

    T_ASSERT(start_reading_log(), "log file opened");
    bindvar_dump(b, 400);
    stop_reading_log();
    bindvar_free(b);
    T_ASSERT(strstr(log_text, "bindvar: ?400(number)=42") != NULL, "number");
    T_ASSERT(strstr(log_text, "bindvar: ?401(string)=some text") != NULL, "string");
    return true;
}

/* ============================================================
 *  Strings and bindvars
 * ============================================================ */

static bool t_null_strings(void)
{
    T_ASSERT_PTR_NULL(csorma_str_build(NULL, 3), "build from NULL");
    csorma_s *s = csb("abc");
    s = csorma_str_con(s, NULL, 3);
    T_ASSERT_PTR_NOT_NULL(s, "string created");
    T_ASSERT_STR_EQ(s->s, "abc", "text unchanged");
    T_ASSERT(csorma_str_is_ok(s), "nothing is missing");
    csorma_str_free(s);

    csorma_s empty = {0};
    T_ASSERT(!csorma_str_is_ok(&empty), "string without text");
    return true;
}

static bool t_set_big_number(void)
{
    csorma_s *sql = csb("");
    OrmaBindvars *b = bindvar_init(NULL);
    bind_to_set_sql_int(sql, b, " set x=?", BIG_NUMBER, BINDVAR_TYPE_Long);
    T_ASSERT_STR_EQ(sql->s, " set x=?600 ", "SQL text");
    T_ASSERT_INT_EQ(b->items, 1, "1 bindvar");

    OrmaDatabase *o = open_db(":memory:", "");
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    sqlite3_stmt *stmt = NULL;
    T_ASSERT_INT_EQ(sqlite3_prepare_v2(o->db, "select ?600", -1, &stmt, NULL), SQLITE_OK, "prepare");
    bind_all_set_bindvars(stmt, b);
    T_ASSERT_INT_EQ(sqlite3_step(stmt), SQLITE_ROW, "1 row");
    T_ASSERT(sqlite3_column_int64(stmt, 0) == BIG_NUMBER, "all 64 bits are used");
    sqlite3_finalize(stmt);
    OrmaDatabase_shutdown(o);
    bindvar_free(b);
    csorma_str_free(sql);
    return true;
}

static bool t_where_null_string(void)
{
    OrmaBindvars *b = bindvar_add_s(NULL, NULL);
    T_ASSERT_PTR_NOT_NULL(b, "bindvars created");
    OrmaDatabase *o = open_db(":memory:", "");
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    sqlite3_stmt *stmt = NULL;
    T_ASSERT_INT_EQ(sqlite3_prepare_v2(o->db, "select ?400 is NULL", -1, &stmt, NULL), SQLITE_OK, "prepare");
    // HINT: use another value first, so that the test sees the change to NULL
    sqlite3_bind_int(stmt, 400, 1);
    bind_all_where_bindvars(stmt, b);
    T_ASSERT_INT_EQ(sqlite3_step(stmt), SQLITE_ROW, "1 row");
    T_ASSERT_INT_EQ(sqlite3_column_int(stmt, 0), 1, "value is NULL");
    sqlite3_finalize(stmt);
    OrmaDatabase_shutdown(o);
    bindvar_free(b);
    return true;
}

static bool t_bindvars_without_list(void)
{
    // HINT: both must do nothing. "stmt" is NULL, so any use of it would be an error
    const OrmaBindvars no_array = {.items = 1, .b = NULL};
    OrmaBindvars *no_items = bindvar_init(NULL);
    T_ASSERT_PTR_NOT_NULL(no_items, "bindvars created");
    OrmaBindvar one_bindvar = {0};
    const OrmaBindvars zero_items = {.items = 0, .b = &one_bindvar};
    bind_all_set_bindvars(NULL, &zero_items);
    bind_all_where_bindvars(NULL, &zero_items);
    bind_all_set_bindvars(NULL, NULL);
    bind_all_set_bindvars(NULL, &no_array);
    bind_all_set_bindvars(NULL, no_items);
    bind_all_where_bindvars(NULL, NULL);
    bind_all_where_bindvars(NULL, &no_array);
    bind_all_where_bindvars(NULL, no_items);
    bindvar_free(no_items);
    return true;
}

static bool t_unknown_bindvar_type(void)
{
    const BINDVAR_TYPE unknown_type = (BINDVAR_TYPE)99;
    csorma_s *set = csb("");
    csorma_s *where = csb("");
    OrmaBindvars *b = bindvar_init(NULL);
    bind_to_set_sql_int(set, b, " set x=?", 1, unknown_type);
    bind_to_where_sql_int(where, b, "and x=?", 1, unknown_type, "");
    T_ASSERT_INT_EQ(b->items, 0, "no bindvar added");
    T_ASSERT(!csorma_str_is_ok(set), "SET text must not be used");
    T_ASSERT(!csorma_str_is_ok(where), "WHERE text must not be used");
    csorma_str_free(set);
    csorma_str_free(where);

    // HINT: values of an unknown type are never bound, so they stay NULL
    b = bindvar_add_n(b, 1, unknown_type);
    OrmaDatabase *o = open_db(":memory:", "");
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    sqlite3_stmt *stmt = NULL;
    const char *sql = "select (?1 is NULL) + (?400 is NULL) + (?600 is NULL)";
    T_ASSERT_INT_EQ(sqlite3_prepare_v2(o->db, sql, -1, &stmt, NULL), SQLITE_OK, "prepare");
    bindvar_to_stmt(stmt, 1, unknown_type, 1, 1, NULL);
    bind_all_where_bindvars(stmt, b);
    bind_all_set_bindvars(stmt, b);
    T_ASSERT_INT_EQ(sqlite3_step(stmt), SQLITE_ROW, "1 row");
    T_ASSERT_INT_EQ(sqlite3_column_int(stmt, 0), 3, "all 3 values are NULL");
    sqlite3_finalize(stmt);
    OrmaDatabase_shutdown(o);
    bindvar_free(b);
    return true;
}

/* ============================================================
 *  Database functions
 * ============================================================ */

static bool t_versions(void)
{
    T_ASSERT_STR_EQ(csorma_get_sqlite_version(), sqlite3_libversion(), "sqlite version");
    T_ASSERT(strlen(csorma_get_version()) > 0, "csorma version");
    T_ASSERT(strlen(csorma_get_sqlcipher_version()) > 0, "sqlcipher version");
    return true;
}

static bool t_empty_path(void)
{
    // HINT: sqlite makes a temporary database when the path is empty
    OrmaDatabase *o = OrmaDatabase_init(NULL, 0, NULL, 0);
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(o, (const uint8_t *)"select 5"), 5, "database works");
    OrmaDatabase_shutdown(o);
    return true;
}

static bool t_database_without_handle(void)
{
    OrmaDatabase o = {0};
    T_ASSERT_INT_EQ(OrmaDatabase_run_multi_sql(&o, (const uint8_t *)"select 1"), CSORMA_GENERIC_RESULT_ERROR, "run SQL");
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(&o, (const uint8_t *)"select 1"), 0, "get number");
    OrmaDatabase_do_schema_upgrade(&o, 1);
    return true;
}

static bool t_schema_version_zero(void)
{
    OrmaDatabase *o = open_db(":memory:", "");
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    T_ASSERT(start_reading_log(), "log file opened");
    OrmaDatabase_do_schema_upgrade(o, 0);
    stop_reading_log();
    T_ASSERT(strstr(log_text, "are both 0") != NULL, "there is a warning");
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(o, (const uint8_t *)"select db_version from orma_schema"), 0, "version");
    OrmaDatabase_shutdown(o);
    return true;
}

static bool t_null_column_name(void)
{
    OrmaDatabase *o = open_db(":memory:", "");
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    sqlite3_stmt *stmt = NULL;
    T_ASSERT_INT_EQ(sqlite3_prepare_v2(o->db, "select 5 as a", -1, &stmt, NULL), SQLITE_OK, "prepare");
    T_ASSERT_INT_EQ(sqlite3_step(stmt), SQLITE_ROW, "1 row");
    T_ASSERT_INT_EQ(__rs_getInt(stmt, "a"), 5, "correct name");
    T_ASSERT_INT_EQ(__rs_getInt(stmt, NULL), 0, "name is NULL");
    csorma_s *text = __rs_getString(stmt, NULL);
    T_ASSERT_PTR_NOT_NULL(text, "string is never NULL");
    T_ASSERT_INT_EQ(text->l, 0, "string is empty");
    csorma_str_free(text);
    sqlite3_finalize(stmt);
    OrmaDatabase_shutdown(o);
    return true;
}

static int busy_count = 0;

/* sqlite calls this when the database is locked. it removes the lock, and then
 * returns 0. this means "do not wait", so the statement gets SQLITE_BUSY once */
static int remove_lock(void *other_db, int count)
{
    (void)count;
    busy_count++;
    sqlite3_exec((sqlite3 *)other_db, "commit;", NULL, NULL, NULL);
    return 0;
}

static bool t_run_sql_int64_waits_for_lock(void)
{
    remove(BUSY_DB_DIR BUSY_DB_NAME);
    OrmaDatabase *o = open_db(BUSY_DB_DIR, BUSY_DB_NAME);
    T_ASSERT_PTR_NOT_NULL(o, "database opened");
    OrmaDatabase_run_multi_sql(o, (const uint8_t *)"create table t(a); insert into t values (5);");
    sqlite3 *other_db = NULL;
    T_ASSERT_INT_EQ(sqlite3_open(BUSY_DB_DIR BUSY_DB_NAME, &other_db), SQLITE_OK, "opened again");
    T_ASSERT_INT_EQ(sqlite3_exec(other_db, "begin exclusive;", NULL, NULL, NULL), SQLITE_OK, "database locked");
    sqlite3_busy_handler(o->db, remove_lock, other_db);
    T_ASSERT_INT_EQ(OrmaDatabase_run_sql_int64(o, (const uint8_t *)"select a from t"), 5, "value found");
    T_ASSERT_INT_EQ(busy_count, 1, "database was locked");
    sqlite3_close(other_db);
    OrmaDatabase_shutdown(o);
    remove(BUSY_DB_DIR BUSY_DB_NAME);
    return true;
}

int main(void)
{
    TEST_SUITE("Log output");
    RUN_TEST(t_logger_null_pointers);
    RUN_TEST(t_bindvar_dump);
    SUITE_END();

    TEST_SUITE("Strings and bindvars");
    RUN_TEST(t_null_strings);
    RUN_TEST(t_set_big_number);
    RUN_TEST(t_where_null_string);
    RUN_TEST(t_bindvars_without_list);
    RUN_TEST(t_unknown_bindvar_type);
    SUITE_END();

    TEST_SUITE("Database functions");
    RUN_TEST(t_versions);
    RUN_TEST(t_empty_path);
    RUN_TEST(t_database_without_handle);
    RUN_TEST(t_schema_version_zero);
    RUN_TEST(t_null_column_name);
    RUN_TEST(t_run_sql_int64_waits_for_lock);
    SUITE_END();

    return test_summary("Rare Paths");
}
