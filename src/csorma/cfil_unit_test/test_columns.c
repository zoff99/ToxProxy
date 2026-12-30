/*
 * test_columns.c — Tests every function of every column of all example tables
 *
 * The generator makes the same functions for each column (columnEq, columnLt,
 * orderBycolumnAsc, ...). So the same checks are used here for each column.
 * They are macros, because the function names are different for each column.
 *
 * How it works: the column gets the values 1 2 3 4 5, one per row. Then a filter
 * is used, and the values of the rows that were found are written into a text.
 * For example columnLt(2) must find "1", and columnGe(2) must find "2345".
 *
 * To test a new column: add 1 "COLUMN_TEST" line for it below, and 1 "RUN_TEST"
 * line in main().
 *
 * Run this test in the directory with the generated files. The tables are created
 * with the generated .sql files.
 */
#include "csorma.h"
// HINT: each table header defines __TABLE_NAME again
#include "Xx1.h"
#undef __TABLE_NAME
#include "Message.h"
#undef __TABLE_NAME
#include "Friendlist.h"
#include "test_framework.h"

#define MAX_TEXT_SIZE 1000
#define BUSY_DB_DIR "/tmp/"
#define BUSY_DB_NAME "_csorma_columns_test.db"

static OrmaDatabase *o = NULL;

/* ============================================================
 *  Helper functions
 * ============================================================ */

static bool run_sql(const char *sql)
{
    return (OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql) == CSORMA_GENERIC_RESULT_OK);
}

static int64_t get_number(const char *sql)
{
    return OrmaDatabase_run_sql_int64(o, (const uint8_t *)sql);
}

static bool run_sql_file(const char *filename)
{
    char sql[10000];
    FILE *file = fopen(filename, "rb");
    if (file == NULL)
    {
        printf("can not open file: %s\n", filename);
        return false;
    }
    const size_t length = fread(sql, 1, sizeof(sql) - 1, file);
    fclose(file);
    sql[length] = '\0';
    return run_sql(sql);
}

static bool open_db(const char *dir, const char *name)
{
    o = OrmaDatabase_init((const uint8_t *)dir, strlen(dir), (const uint8_t *)name, strlen(name));
    if (o == NULL)
    {
        return false;
    }
    return run_sql_file("Xx1.sql") && run_sql_file("Message.sql") && run_sql_file("Friendlist.sql");
}

static bool open_memory_db(void)
{
    return open_db(":memory:", "");
}

static void close_db(void)
{
    OrmaDatabase_shutdown(o);
    o = NULL;
}

/* these functions add 1 value to the text */
static void add_number(char *text, int64_t number)
{
    const size_t used = strlen(text);
    snprintf(text + used, MAX_TEXT_SIZE - used, "%lld", (long long)number);
}

static void add_string(char *text, const csorma_s *string)
{
    const size_t used = strlen(text);
    snprintf(text + used, MAX_TEXT_SIZE - used, "%s", (const char *)string->s);
}

static bool is_same(const char *name, const char *found, const char *expected)
{
    if (strcmp(found, expected) != 0)
    {
        printf("%s: found \"%s\" but expected \"%s\"\n", name, found, expected);
        return false;
    }
    return true;
}

/* ============================================================
 *  Checks for 1 column
 *
 *  TABLE   name of the table, like Message
 *  COLUMN  name of the column, like message_id
 *  ADD     add_number or add_string
 * ============================================================ */

/* read all rows of the select `x`, and compare them with EXPECTED */
#define CHECK_ROWS(TABLE, COLUMN, ADD, NAME, EXPECTED)                            \
    do                                                                            \
    {                                                                             \
        char found[MAX_TEXT_SIZE] = "";                                           \
        TABLE##List *list = x->toList(x);                                         \
        T_ASSERT_PTR_NOT_NULL(list, #TABLE "." #COLUMN);                          \
        for (int64_t i = 0; i < list->items; i++)                                 \
        {                                                                         \
            ADD(found, list->l[i]->COLUMN);                                       \
        }                                                                         \
        orma_free_##TABLE##List(list);                                            \
        T_ASSERT(is_same(#TABLE "." #COLUMN " " NAME, found, EXPECTED), NAME);    \
    }                                                                             \
    while (0)

/* use 1 filter, like FILTER = Lt */
#define CHECK_FILTER(TABLE, COLUMN, ADD, FILTER, VALUE, EXPECTED)                 \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_selectFrom##TABLE(o->db);                                 \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        x->COLUMN##FILTER(x, VALUE)->orderBy##COLUMN##Asc(x);                     \
        CHECK_ROWS(TABLE, COLUMN, ADD, #FILTER, EXPECTED);                        \
    }                                                                             \
    while (0)

/* sort all rows. SORT is Asc or Desc */
#define CHECK_SORT(TABLE, COLUMN, ADD, SORT, EXPECTED)                            \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_selectFrom##TABLE(o->db);                                 \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        x->orderBy##COLUMN##SORT(x);                                              \
        CHECK_ROWS(TABLE, COLUMN, ADD, #SORT, EXPECTED);                          \
    }                                                                             \
    while (0)

/* FILTER is IsNull or IsNotNull */
#define CHECK_NULL_COUNT(TABLE, COLUMN, FILTER, EXPECTED)                         \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_selectFrom##TABLE(o->db);                                 \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        T_ASSERT_INT_EQ(x->COLUMN##FILTER(x)->count(x), EXPECTED,                 \
                        #TABLE "." #COLUMN " " #FILTER);                          \
    }                                                                             \
    while (0)

/* change the rows with the value OLD. the 2nd "Set" is the one that must win */
#define CHECK_SET(TABLE, COLUMN, FIRST, SECOND, OLD)                              \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_update##TABLE(o->db);                                     \
        T_ASSERT_PTR_NOT_NULL(x, "update created");                               \
        x->COLUMN##Set(x, FIRST)->COLUMN##Set(x, SECOND)->COLUMN##Eq(x, OLD);     \
        T_ASSERT_INT_EQ(x->execute(x), 1, #TABLE "." #COLUMN " Set");             \
    }                                                                             \
    while (0)

/* add a new row with the generated insert function */
#define CHECK_INSERT(TABLE, COLUMN, VALUE, SQL_VALUE)                             \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_new_##TABLE(o->db);                                       \
        T_ASSERT_PTR_NOT_NULL(x, "row created");                                  \
        x->COLUMN = VALUE;                                                        \
        T_ASSERT(orma_insertInto##TABLE(x) > 0, #TABLE "." #COLUMN " insert");    \
        orma_free_##TABLE(x);                                                     \
        T_ASSERT_INT_EQ(get_number("select count(*) from " #TABLE                 \
                                   " where " #COLUMN "=" SQL_VALUE),              \
                        1, #TABLE "." #COLUMN " inserted value");                 \
    }                                                                             \
    while (0)

#define FILL_COLUMN(TABLE, COLUMN, VALUES)                                        \
    do                                                                            \
    {                                                                             \
        T_ASSERT(run_sql("delete from " #TABLE ";"), "rows deleted");             \
        T_ASSERT(run_sql("insert into " #TABLE "(" #COLUMN ") values " VALUES),   \
                 #TABLE "." #COLUMN " filled");                                   \
    }                                                                             \
    while (0)

/* an INTEGER PRIMARY KEY is never NULL. it gets the next number (6) instead */
#define TEST_ID_COLUMN(TABLE, COLUMN)                                             \
    do                                                                            \
    {                                                                             \
        FILL_COLUMN(TABLE, COLUMN, "(3),(1),(5),(2),(4)");                        \
        CHECK_FILTER(TABLE, COLUMN, add_number, Eq, 2, "2");                      \
        CHECK_FILTER(TABLE, COLUMN, add_number, NotEq, 2, "1345");                \
        CHECK_FILTER(TABLE, COLUMN, add_number, Lt, 2, "1");                      \
        CHECK_FILTER(TABLE, COLUMN, add_number, Le, 2, "12");                     \
        CHECK_FILTER(TABLE, COLUMN, add_number, Gt, 2, "345");                    \
        CHECK_FILTER(TABLE, COLUMN, add_number, Ge, 2, "2345");                   \
        CHECK_FILTER(TABLE, COLUMN, add_number, Like, csb("2%"), "2");            \
        CHECK_FILTER(TABLE, COLUMN, add_number, NotLike, csb("2%"), "1345");      \
        CHECK_SORT(TABLE, COLUMN, add_number, Asc, "12345");                      \
        CHECK_SORT(TABLE, COLUMN, add_number, Desc, "54321");                     \
        CHECK_SET(TABLE, COLUMN, 7, 8, 3);                                        \
        CHECK_SORT(TABLE, COLUMN, add_number, Asc, "12458");                      \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNull, 0);                               \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNotNull, 5);                            \
    }                                                                             \
    while (0)

#define TEST_NUMBER_COLUMN(TABLE, COLUMN)                                         \
    do                                                                            \
    {                                                                             \
        TEST_ID_COLUMN(TABLE, COLUMN);                                            \
        FILL_COLUMN(TABLE, COLUMN, "(1),(2),(NULL)");                             \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNull, 1);                               \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNotNull, 2);                            \
        CHECK_INSERT(TABLE, COLUMN, 6, "6");                                      \
    }                                                                             \
    while (0)

#define TEST_STRING_COLUMN(TABLE, COLUMN)                                         \
    do                                                                            \
    {                                                                             \
        FILL_COLUMN(TABLE, COLUMN, "('3'),('1'),('5'),('2'),('4')");              \
        CHECK_FILTER(TABLE, COLUMN, add_string, Eq, csb("2"), "2");               \
        CHECK_FILTER(TABLE, COLUMN, add_string, NotEq, csb("2"), "1345");         \
        CHECK_FILTER(TABLE, COLUMN, add_string, Lt, csb("2"), "1");               \
        CHECK_FILTER(TABLE, COLUMN, add_string, Le, csb("2"), "12");              \
        CHECK_FILTER(TABLE, COLUMN, add_string, Gt, csb("2"), "345");             \
        CHECK_FILTER(TABLE, COLUMN, add_string, Ge, csb("2"), "2345");            \
        CHECK_FILTER(TABLE, COLUMN, add_string, Like, csb("2%"), "2");            \
        CHECK_FILTER(TABLE, COLUMN, add_string, NotLike, csb("2%"), "1345");      \
        CHECK_SORT(TABLE, COLUMN, add_string, Asc, "12345");                      \
        CHECK_SORT(TABLE, COLUMN, add_string, Desc, "54321");                     \
        CHECK_SET(TABLE, COLUMN, csb("7"), csb("8"), csb("3"));                   \
        CHECK_SORT(TABLE, COLUMN, add_string, Asc, "12458");                      \
        FILL_COLUMN(TABLE, COLUMN, "('1'),('2'),(NULL)");                         \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNull, 1);                               \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNotNull, 2);                            \
        CHECK_INSERT(TABLE, COLUMN, csb("it's 6"), "'it''s 6'");                  \
    }                                                                             \
    while (0)

/* there are only 2 values here, so each filter is checked with both of them */
#define TEST_BOOL_COLUMN(TABLE, COLUMN)                                           \
    do                                                                            \
    {                                                                             \
        FILL_COLUMN(TABLE, COLUMN, "(1),(0)");                                    \
        CHECK_FILTER(TABLE, COLUMN, add_number, Eq, false, "0");                  \
        CHECK_FILTER(TABLE, COLUMN, add_number, Eq, true, "1");                   \
        CHECK_FILTER(TABLE, COLUMN, add_number, NotEq, false, "1");               \
        CHECK_FILTER(TABLE, COLUMN, add_number, NotEq, true, "0");                \
        CHECK_FILTER(TABLE, COLUMN, add_number, Lt, false, "");                   \
        CHECK_FILTER(TABLE, COLUMN, add_number, Lt, true, "0");                   \
        CHECK_FILTER(TABLE, COLUMN, add_number, Le, false, "0");                  \
        CHECK_FILTER(TABLE, COLUMN, add_number, Le, true, "01");                  \
        CHECK_FILTER(TABLE, COLUMN, add_number, Gt, false, "1");                  \
        CHECK_FILTER(TABLE, COLUMN, add_number, Gt, true, "");                    \
        CHECK_FILTER(TABLE, COLUMN, add_number, Ge, false, "01");                 \
        CHECK_FILTER(TABLE, COLUMN, add_number, Ge, true, "1");                   \
        CHECK_FILTER(TABLE, COLUMN, add_number, Like, csb("1"), "1");             \
        CHECK_FILTER(TABLE, COLUMN, add_number, NotLike, csb("1"), "0");          \
        CHECK_SORT(TABLE, COLUMN, add_number, Asc, "01");                         \
        CHECK_SORT(TABLE, COLUMN, add_number, Desc, "10");                        \
        CHECK_SET(TABLE, COLUMN, true, false, true);                              \
        CHECK_SORT(TABLE, COLUMN, add_number, Asc, "00");                         \
        FILL_COLUMN(TABLE, COLUMN, "(0),(0),(NULL)");                             \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNull, 1);                               \
        CHECK_NULL_COUNT(TABLE, COLUMN, IsNotNull, 2);                            \
        CHECK_INSERT(TABLE, COLUMN, true, "1");                                   \
    }                                                                             \
    while (0)

/* ============================================================
 *  All columns of all tables
 * ============================================================ */

/* makes the test function for 1 column, its name is t_TABLE_COLUMN.
 * HINT: small functions, because Fil-C needs very long to compile big ones */
#define COLUMN_TEST(TABLE, COLUMN, CHECKS)                                        \
    static bool t_##TABLE##_##COLUMN(void)                                        \
    {                                                                             \
        T_ASSERT(open_memory_db(), "database opened");                            \
        CHECKS(TABLE, COLUMN);                                                    \
        close_db();                                                               \
        return true;                                                              \
    }

COLUMN_TEST(Xx1, pid, TEST_ID_COLUMN)
COLUMN_TEST(Xx1, txt1, TEST_STRING_COLUMN)
COLUMN_TEST(Xx1, int1, TEST_NUMBER_COLUMN)
COLUMN_TEST(Xx1, bool1, TEST_BOOL_COLUMN)

COLUMN_TEST(Message, id, TEST_ID_COLUMN)
COLUMN_TEST(Message, message_id, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, tox_friendpubkey, TEST_STRING_COLUMN)
COLUMN_TEST(Message, direction, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, tox_message_type, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, trifa_message_type, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, state, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, ft_accepted, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, ft_outgoing_started, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, filedb_id, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, filetransfer_id, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, sent_timestamp, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, sent_timestamp_ms, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, rcvd_timestamp, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, rcvd_timestamp_ms, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, read, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, send_retries, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, is_new, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, text, TEST_STRING_COLUMN)
COLUMN_TEST(Message, filename_fullpath, TEST_STRING_COLUMN)
COLUMN_TEST(Message, msg_id_hash, TEST_STRING_COLUMN)
COLUMN_TEST(Message, raw_msgv2_bytes, TEST_STRING_COLUMN)
COLUMN_TEST(Message, msg_version, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, resend_count, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, ft_outgoing_queued, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, msg_at_relay, TEST_BOOL_COLUMN)
COLUMN_TEST(Message, msg_idv3_hash, TEST_STRING_COLUMN)
COLUMN_TEST(Message, sent_push, TEST_NUMBER_COLUMN)
COLUMN_TEST(Message, filetransfer_kind, TEST_NUMBER_COLUMN)

COLUMN_TEST(Friendlist, tox_public_key_string, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, name, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, alias_name, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, friendlist_id, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, status_message, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, message_id, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, read, TEST_BOOL_COLUMN)
COLUMN_TEST(Friendlist, tox_connection, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, tox_connection_real, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, tox_connection_on_off, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, tox_connection_on_off_real, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, tox_user_status, TEST_NUMBER_COLUMN)
COLUMN_TEST(Friendlist, avatar_pathname, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, avatar_filename, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, avatar_hex, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, avatar_hash_hex, TEST_STRING_COLUMN)
COLUMN_TEST(Friendlist, avatar_update, TEST_BOOL_COLUMN)

static bool t_int64_values(void)
{
    // HINT: these values do not fit into 32 bits
    T_ASSERT(open_memory_db(), "database opened");
    Message *m = orma_new_Message(o->db);
    T_ASSERT_PTR_NOT_NULL(m, "row created");
    m->message_id = INT64_MAX;
    T_ASSERT(orma_insertIntoMessage(m) > 0, "row inserted");
    orma_free_Message(m);

    m = orma_updateMessage(o->db);
    T_ASSERT_PTR_NOT_NULL(m, "update created");
    m->filedb_idSet(m, INT64_MIN)->message_idEq(m, INT64_MAX);
    T_ASSERT_INT_EQ(m->execute(m), 1, "row found by a big number");

    m = orma_selectFromMessage(o->db);
    T_ASSERT_PTR_NOT_NULL(m, "select created");
    MessageList *list = m->toList(m);
    T_ASSERT_PTR_NOT_NULL(list, "list created");
    T_ASSERT_INT_EQ(list->items, 1, "1 row");
    T_ASSERT(list->l[0]->message_id == INT64_MAX, "biggest number");
    T_ASSERT(list->l[0]->filedb_id == INT64_MIN, "smallest number");
    orma_free_MessageList(list);
    close_db();
    return true;
}

/* ============================================================
 *  Errors, for each table. COLUMN must be a number column
 * ============================================================ */

#define TEST_NULL_POINTERS(TABLE)                                                 \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_selectFrom##TABLE(o->db);                                 \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        T_ASSERT_INT_EQ(x->count(NULL), -1, "count of NULL");                     \
        T_ASSERT_INT_EQ(x->execute(NULL), -1, "execute of NULL");                 \
        T_ASSERT_PTR_NULL(x->toList(NULL), "toList of NULL");                     \
        T_ASSERT_INT_EQ(orma_insertInto##TABLE(NULL), -1, "insert of NULL");      \
        orma_free_##TABLE(x);                                                     \
        orma_free_##TABLE(NULL);                                                  \
        orma_free_##TABLE##List(NULL);                                            \
        TABLE##List *list = calloc(1, sizeof(TABLE##List));                       \
        T_ASSERT_PTR_NOT_NULL(list, "list created");                              \
        list->items = 1; /* wrong on purpose, there is no array */                \
        orma_free_##TABLE##List(list);                                            \
    }                                                                             \
    while (0)

/* run each kind of SQL statement once, and check the result */
#define CHECK_ALL_RESULTS(TABLE, COLUMN, EXPECTED)                                \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_new_##TABLE(o->db);                                       \
        T_ASSERT_PTR_NOT_NULL(x, "row created");                                  \
        T_ASSERT_INT_EQ(orma_insertInto##TABLE(x), EXPECTED, #TABLE " insert");   \
        orma_free_##TABLE(x);                                                     \
        x = orma_update##TABLE(o->db);                                            \
        T_ASSERT_PTR_NOT_NULL(x, "update created");                               \
        x->COLUMN##Set(x, 9);                                                     \
        T_ASSERT_INT_EQ(x->execute(x), EXPECTED, #TABLE " update");               \
        x = orma_deleteFrom##TABLE(o->db);                                        \
        T_ASSERT_PTR_NOT_NULL(x, "delete created");                               \
        T_ASSERT_INT_EQ(x->execute(x), EXPECTED, #TABLE " delete");               \
    }                                                                             \
    while (0)

#define CHECK_SELECT_FAILS(TABLE, COLUMN, EXPECTED)                               \
    do                                                                            \
    {                                                                             \
        TABLE *x = orma_selectFrom##TABLE(o->db);                                 \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        x->COLUMN##Eq(x, 1);                                                      \
        T_ASSERT_INT_EQ(x->count(x), EXPECTED, #TABLE " count");                  \
        x = orma_selectFrom##TABLE(o->db);                                        \
        T_ASSERT_PTR_NOT_NULL(x, "select created");                               \
        TABLE##List *list = x->COLUMN##Eq(x, 1)->toList(x);                       \
        T_ASSERT_PTR_NOT_NULL(list, "list created");                              \
        T_ASSERT_INT_EQ(list->items, 0, #TABLE " list is empty");                 \
        orma_free_##TABLE##List(list);                                            \
    }                                                                             \
    while (0)

#define TEST_SQL_ERRORS(TABLE, COLUMN)                                            \
    do                                                                            \
    {                                                                             \
        /* result -2: the statement is correct, but running it fails */           \
        FILL_COLUMN(TABLE, COLUMN, "(1),(2)");                                    \
        T_ASSERT(run_sql(                                                         \
            "create trigger t1 before insert on " #TABLE                          \
            " begin select raise(abort, 'no insert'); end;"                       \
            "create trigger t2 before update on " #TABLE                          \
            " begin select raise(abort, 'no update'); end;"                       \
            "create trigger t3 before delete on " #TABLE                          \
            " begin select raise(abort, 'no delete'); end;"), "triggers");        \
        CHECK_ALL_RESULTS(TABLE, COLUMN, -2);                                     \
        T_ASSERT_INT_EQ(get_number("select count(*) from " #TABLE), 2,            \
                        #TABLE " is unchanged");                                  \
                                                                                  \
        /* result -3: the table does not exist */                                 \
        T_ASSERT(run_sql("drop table " #TABLE ";"), "table dropped");             \
        CHECK_ALL_RESULTS(TABLE, COLUMN, -3);                                     \
        CHECK_SELECT_FAILS(TABLE, COLUMN, -3);                                    \
                                                                                  \
        /* reading from this view gives an "integer overflow" error */            \
        T_ASSERT(run_sql("create view " #TABLE                                    \
                         " as select abs(-9223372036854775807 - 1) as " #COLUMN   \
                         ";"), "view created");                                   \
        CHECK_SELECT_FAILS(TABLE, COLUMN, -2);                                    \
    }                                                                             \
    while (0)

/* in each run another allocation fails, until a run works without a failure */
#define TEST_OUT_OF_MEMORY(TABLE, COLUMN)                                         \
    do                                                                            \
    {                                                                             \
        int number = 0;                                                           \
        bool did_fail = true;                                                     \
        while (did_fail)                                                          \
        {                                                                         \
            number++;                                                             \
            FILL_COLUMN(TABLE, COLUMN, "(1),(2),(3)");                            \
            fail_alloc_start(number);                                             \
            TABLE *x = orma_selectFrom##TABLE(o->db);                             \
            if (x != NULL)                                                        \
            {                                                                     \
                orma_free_##TABLE##List(x->COLUMN##Ge(x, 1)->toList(x));          \
            }                                                                     \
            x = orma_selectFrom##TABLE(o->db);                                    \
            if (x != NULL)                                                        \
            {                                                                     \
                x->COLUMN##Ge(x, 1)->count(x);                                    \
            }                                                                     \
            x = orma_update##TABLE(o->db);                                        \
            if (x != NULL)                                                        \
            {                                                                     \
                x->COLUMN##Set(x, 4)->COLUMN##Eq(x, 2)->execute(x);               \
            }                                                                     \
            x = orma_deleteFrom##TABLE(o->db);                                    \
            if (x != NULL)                                                        \
            {                                                                     \
                x->COLUMN##Eq(x, 4)->execute(x);                                  \
            }                                                                     \
            x = orma_new_##TABLE(o->db);                                          \
            if (x != NULL)                                                        \
            {                                                                     \
                orma_insertInto##TABLE(x);                                        \
                orma_free_##TABLE(x);                                             \
            }                                                                     \
            did_fail = fail_alloc_stop();                                         \
            /* the rows 1 and 3 must never be changed or deleted */               \
            T_ASSERT_INT_EQ(get_number("select count(*) from " #TABLE             \
                                       " where " #COLUMN " in (1,3)"),            \
                            2, #TABLE " other rows are unchanged");               \
        }                                                                         \
        T_ASSERT(number > 50, "allocations did fail");                            \
    }                                                                             \
    while (0)

static bool t_Xx1_null_pointers(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_NULL_POINTERS(Xx1);
    close_db();
    return true;
}

static bool t_Message_null_pointers(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_NULL_POINTERS(Message);
    close_db();
    return true;
}

static bool t_Friendlist_null_pointers(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_NULL_POINTERS(Friendlist);
    close_db();
    return true;
}

static bool t_Xx1_sql_errors(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_SQL_ERRORS(Xx1, int1);
    close_db();
    return true;
}

static bool t_Message_sql_errors(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_SQL_ERRORS(Message, message_id);
    close_db();
    return true;
}

static bool t_Friendlist_sql_errors(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_SQL_ERRORS(Friendlist, message_id);
    close_db();
    return true;
}

static bool t_Xx1_out_of_memory(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_OUT_OF_MEMORY(Xx1, int1);
    close_db();
    return true;
}

static bool t_Message_out_of_memory(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_OUT_OF_MEMORY(Message, message_id);
    close_db();
    return true;
}

static bool t_Friendlist_out_of_memory(void)
{
    T_ASSERT(open_memory_db(), "database opened");
    TEST_OUT_OF_MEMORY(Friendlist, message_id);
    close_db();
    return true;
}

/* ============================================================
 *  Database is locked by another connection (SQLITE_BUSY)
 * ============================================================ */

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

#define TEST_BUSY(TABLE, COLUMN)                                                  \
    do                                                                            \
    {                                                                             \
        FILL_COLUMN(TABLE, COLUMN, "(1),(2),(3)");                                \
        T_ASSERT_INT_EQ(sqlite3_exec(other_db, "begin exclusive;", NULL, NULL,    \
                                     NULL), SQLITE_OK, "database locked");        \
        busy_count = 0;                                                           \
        CHECK_SORT(TABLE, COLUMN, add_number, Asc, "123");                        \
        T_ASSERT_INT_EQ(busy_count, 1, "database was locked");                    \
    }                                                                             \
    while (0)

static bool t_to_list_waits_for_lock(void)
{
    remove(BUSY_DB_DIR BUSY_DB_NAME);
    T_ASSERT(open_db(BUSY_DB_DIR, BUSY_DB_NAME), "database opened");
    sqlite3 *other_db = NULL;
    T_ASSERT_INT_EQ(sqlite3_open(BUSY_DB_DIR BUSY_DB_NAME, &other_db), SQLITE_OK, "opened again");
    sqlite3_busy_handler(o->db, remove_lock, other_db);
    TEST_BUSY(Xx1, int1);
    TEST_BUSY(Message, message_id);
    TEST_BUSY(Friendlist, message_id);
    sqlite3_close(other_db);
    close_db();
    remove(BUSY_DB_DIR BUSY_DB_NAME);
    return true;
}

int main(void)
{
    TEST_SUITE("Columns of table Xx1");
    RUN_TEST(t_Xx1_pid);
    RUN_TEST(t_Xx1_txt1);
    RUN_TEST(t_Xx1_int1);
    RUN_TEST(t_Xx1_bool1);
    SUITE_END();

    TEST_SUITE("Columns of table Message");
    RUN_TEST(t_Message_id);
    RUN_TEST(t_Message_message_id);
    RUN_TEST(t_Message_tox_friendpubkey);
    RUN_TEST(t_Message_direction);
    RUN_TEST(t_Message_tox_message_type);
    RUN_TEST(t_Message_trifa_message_type);
    RUN_TEST(t_Message_state);
    RUN_TEST(t_Message_ft_accepted);
    RUN_TEST(t_Message_ft_outgoing_started);
    RUN_TEST(t_Message_filedb_id);
    RUN_TEST(t_Message_filetransfer_id);
    RUN_TEST(t_Message_sent_timestamp);
    RUN_TEST(t_Message_sent_timestamp_ms);
    RUN_TEST(t_Message_rcvd_timestamp);
    RUN_TEST(t_Message_rcvd_timestamp_ms);
    RUN_TEST(t_Message_read);
    RUN_TEST(t_Message_send_retries);
    RUN_TEST(t_Message_is_new);
    RUN_TEST(t_Message_text);
    RUN_TEST(t_Message_filename_fullpath);
    RUN_TEST(t_Message_msg_id_hash);
    RUN_TEST(t_Message_raw_msgv2_bytes);
    RUN_TEST(t_Message_msg_version);
    RUN_TEST(t_Message_resend_count);
    RUN_TEST(t_Message_ft_outgoing_queued);
    RUN_TEST(t_Message_msg_at_relay);
    RUN_TEST(t_Message_msg_idv3_hash);
    RUN_TEST(t_Message_sent_push);
    RUN_TEST(t_Message_filetransfer_kind);
    SUITE_END();

    TEST_SUITE("Columns of table Friendlist");
    RUN_TEST(t_Friendlist_tox_public_key_string);
    RUN_TEST(t_Friendlist_name);
    RUN_TEST(t_Friendlist_alias_name);
    RUN_TEST(t_Friendlist_friendlist_id);
    RUN_TEST(t_Friendlist_status_message);
    RUN_TEST(t_Friendlist_message_id);
    RUN_TEST(t_Friendlist_read);
    RUN_TEST(t_Friendlist_tox_connection);
    RUN_TEST(t_Friendlist_tox_connection_real);
    RUN_TEST(t_Friendlist_tox_connection_on_off);
    RUN_TEST(t_Friendlist_tox_connection_on_off_real);
    RUN_TEST(t_Friendlist_tox_user_status);
    RUN_TEST(t_Friendlist_avatar_pathname);
    RUN_TEST(t_Friendlist_avatar_filename);
    RUN_TEST(t_Friendlist_avatar_hex);
    RUN_TEST(t_Friendlist_avatar_hash_hex);
    RUN_TEST(t_Friendlist_avatar_update);
    SUITE_END();

    TEST_SUITE("Big numbers");
    RUN_TEST(t_int64_values);
    SUITE_END();

    TEST_SUITE("Errors");
    RUN_TEST(t_Xx1_null_pointers);
    RUN_TEST(t_Message_null_pointers);
    RUN_TEST(t_Friendlist_null_pointers);
    RUN_TEST(t_Xx1_sql_errors);
    RUN_TEST(t_Message_sql_errors);
    RUN_TEST(t_Friendlist_sql_errors);
    RUN_TEST(t_Xx1_out_of_memory);
    RUN_TEST(t_Message_out_of_memory);
    RUN_TEST(t_Friendlist_out_of_memory);
    RUN_TEST(t_to_list_waits_for_lock);
    SUITE_END();

    return test_summary("All columns of all tables");
}
