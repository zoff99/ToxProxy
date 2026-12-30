/*
 * test_table.c — Tests for the generated table code
 *
 * Uses the table "Xx1", generated from project/_csorma_xx1.java. It has the
 * columns: pid (primary key), txt1 (text), int1 (number), bool1 (boolean)
 *
 * The out of memory tests run the same function again and again. In the 1st run
 * the 1st allocation fails, in the 2nd run the 2nd one, and so on, until a run
 * is complete without a failure.
 */
#include "csorma.h"
#include "Xx1.h"
#include "test_framework.h"

#include <pthread.h>

#define NUM_THREADS 4
#define ROWS_PER_THREAD 200
#define NUM_ROWS 3

static OrmaDatabase *o = NULL;

/* ============================================================
 *  Helper functions
 * ============================================================ */

static bool open_db(void)
{
    const char *dir = ":memory:";
    o = OrmaDatabase_init((const uint8_t *)dir, strlen(dir), (const uint8_t *)"", 0);
    if (o == NULL)
    {
        return false;
    }
    const char *sql = "CREATE TABLE \"Xx1\" (\"pid\" INTEGER, \"txt1\" TEXT, \"int1\" INTEGER, "
                      "\"bool1\" BOOLEAN, PRIMARY KEY(\"pid\" AUTOINCREMENT));";
    return (OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql) == CSORMA_GENERIC_RESULT_OK);
}

static void close_db(void)
{
    OrmaDatabase_shutdown(o);
    o = NULL;
}

static int64_t run_sql(const char *sql)
{
    return OrmaDatabase_run_sql_int64(o, (const uint8_t *)sql);
}

static int64_t insert_row(const char *text, int32_t number)
{
    Xx1 *x = orma_new_Xx1(o->db);
    if (x == NULL)
    {
        return -1;
    }
    x->txt1 = csb(text);
    x->int1 = number;
    x->bool1 = true;
    int64_t row_id = orma_insertIntoXx1(x);
    orma_free_Xx1(x);
    return row_id;
}

/* the table then has the rows: 1 "old", 2 "old", 3 "old" */
static void reset_rows(void)
{
    OrmaDatabase_run_multi_sql(o, (const uint8_t *)"delete from Xx1;");
    for (int i = 1; i <= NUM_ROWS; i++)
    {
        insert_row("old", i);
    }
}

/* ============================================================
 *  Normal use
 * ============================================================ */

static bool t_insert_select_update_delete(void)
{
    T_ASSERT(open_db(), "database opened");
    reset_rows();

    Xx1 *x = orma_selectFromXx1(o->db);
    Xx1List *list = x->int1Ge(x, 2)->txt1Like(x, csb("ol%"))->orderByint1Desc(x)->toList(x);
    T_ASSERT_PTR_NOT_NULL(list, "list created");
    T_ASSERT_INT_EQ(list->items, 2, "2 rows found");
    T_ASSERT_INT_EQ(list->l[0]->int1, 3, "sorted, 1st row");
    T_ASSERT_INT_EQ(list->l[1]->int1, 2, "sorted, 2nd row");
    T_ASSERT_STR_EQ(list->l[0]->txt1->s, "old", "text");
    orma_free_Xx1List(list);

    x = orma_updateXx1(o->db);
    T_ASSERT_INT_EQ(x->txt1Set(x, csb("new"))->bool1Set(x, false)->int1Eq(x, 2)->execute(x), 1, "1 row updated");
    x = orma_selectFromXx1(o->db);
    T_ASSERT_INT_EQ(x->txt1Eq(x, csb("new"))->bool1Eq(x, false)->count(x), 1, "1 row changed");

    x = orma_deleteFromXx1(o->db);
    T_ASSERT_INT_EQ(x->int1NotEq(x, 2)->execute(x), 2, "2 rows deleted");
    x = orma_selectFromXx1(o->db);
    T_ASSERT_INT_EQ(x->count(x), 1, "1 row left");
    close_db();
    return true;
}

static bool t_strings_of_many_sizes(void)
{
    T_ASSERT(open_db(), "database opened");
    char text[600];
    for (int length = 0; length < (int)sizeof(text); length++)
    {
        memset(text, 'a', sizeof(text));
        text[length] = '\0';
        T_ASSERT(insert_row(text, length) > 0, "row inserted");
    }

    Xx1 *x = orma_selectFromXx1(o->db);
    Xx1List *list = x->orderByint1Asc(x)->toList(x);
    T_ASSERT_PTR_NOT_NULL(list, "list created");
    T_ASSERT_INT_EQ(list->items, sizeof(text), "all rows found");
    for (int i = 0; i < list->items; i++)
    {
        T_ASSERT_INT_EQ(list->l[i]->txt1->l, i, "text length");
        T_ASSERT_INT_EQ(strlen((const char *)list->l[i]->txt1->s), i, "text is terminated");
    }
    orma_free_Xx1List(list);
    close_db();
    return true;
}

static bool t_random_bytes(void)
{
    T_ASSERT(open_db(), "database opened");
    srand(1); // HINT: always the same numbers, so that an error can be repeated
    for (int i = 0; i < 500; i++)
    {
        char bytes[64];
        const int length = rand() % (int)sizeof(bytes);
        for (int k = 0; k < length; k++)
        {
            bytes[k] = (char)(rand() % 256);
        }
        Xx1 *x = orma_new_Xx1(o->db);
        T_ASSERT_PTR_NOT_NULL(x, "row created");
        x->txt1 = csc(bytes, length);
        T_ASSERT(orma_insertIntoXx1(x) > 0, "row inserted");
        orma_free_Xx1(x);

        x = orma_selectFromXx1(o->db);
        T_ASSERT(x->txt1Eq(x, csc(bytes, length))->count(x) >= 1, "row found again");
        x = orma_selectFromXx1(o->db);
        x->txt1Like(x, csc(bytes, length));
        x->count(x);
    }
    Xx1 *x = orma_selectFromXx1(o->db);
    Xx1List *list = x->toList(x);
    T_ASSERT_PTR_NOT_NULL(list, "list created");
    T_ASSERT_INT_EQ(list->items, 500, "all rows found");
    orma_free_Xx1List(list);
    close_db();
    return true;
}

static void *insert_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < ROWS_PER_THREAD; i++)
    {
        insert_row("thread", i);
        Xx1 *x = orma_selectFromXx1(o->db);
        orma_free_Xx1List(x->int1Eq(x, i)->toList(x));
    }
    return NULL;
}

static bool t_threads(void)
{
    T_ASSERT(open_db(), "database opened");
    pthread_t threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++)
    {
        T_ASSERT_INT_EQ(pthread_create(&threads[i], NULL, insert_thread, NULL), 0, "thread started");
    }
    for (int i = 0; i < NUM_THREADS; i++)
    {
        pthread_join(threads[i], NULL);
    }
    T_ASSERT_INT_EQ(run_sql("select count(*) from Xx1"), NUM_THREADS * ROWS_PER_THREAD, "all rows inserted");
    close_db();
    return true;
}

/* ============================================================
 *  Wrong use
 * ============================================================ */

static bool t_null_pointers(void)
{
    T_ASSERT(open_db(), "database opened");
    Xx1 *x = orma_selectFromXx1(o->db);
    T_ASSERT_INT_EQ(x->count(NULL), -1, "count of NULL");
    T_ASSERT_INT_EQ(x->execute(NULL), -1, "execute of NULL");
    T_ASSERT_PTR_NULL(x->toList(NULL), "toList of NULL");
    T_ASSERT_INT_EQ(orma_insertIntoXx1(NULL), -1, "insert of NULL");
    orma_free_Xx1(x);
    orma_free_Xx1(NULL);
    orma_free_Xx1List(NULL);
    close_db();
    return true;
}

static bool t_no_database(void)
{
    Xx1 *x = orma_selectFromXx1(NULL);
    T_ASSERT(x->count(x) < 0, "count without a database");
    x = orma_selectFromXx1(NULL);
    Xx1List *list = x->toList(x);
    T_ASSERT_PTR_NOT_NULL(list, "list created");
    T_ASSERT_INT_EQ(list->items, 0, "list is empty");
    orma_free_Xx1List(list);
    x = orma_deleteFromXx1(NULL);
    T_ASSERT(x->execute(x) < 0, "delete without a database");
    return true;
}

/* ============================================================
 *  Out of memory
 * ============================================================ */

static bool t_insert_out_of_memory(void)
{
    T_ASSERT(open_db(), "database opened");
    int number = 0;
    bool did_fail = true;
    while (did_fail)
    {
        number++;
        fail_alloc_start(number);
        insert_row("text", number);
        did_fail = fail_alloc_stop();
    }
    T_ASSERT(number > 5, "allocations did fail");
    close_db();
    return true;
}

static bool t_select_out_of_memory(void)
{
    T_ASSERT(open_db(), "database opened");
    reset_rows();
    int number = 0;
    bool did_fail = true;
    while (did_fail)
    {
        number++;
        fail_alloc_start(number);
        Xx1List *list = NULL;
        Xx1 *x = orma_selectFromXx1(o->db);
        if (x != NULL)
        {
            list = x->int1Ge(x, 1)->orderByint1Asc(x)->toList(x);
        }
        did_fail = fail_alloc_stop();

        if (list != NULL)
        {
            T_ASSERT(list->items <= NUM_ROWS, "not too many rows");
            T_ASSERT((list->items == NUM_ROWS) || did_fail, "all rows found when nothing failed");
            for (int i = 0; i < list->items; i++)
            {
                T_ASSERT_PTR_NOT_NULL(list->l[i]->txt1, "text is never NULL");
                T_ASSERT_STR_EQ(list->l[i]->txt1->s, "old", "text is complete");
            }
        }
        orma_free_Xx1List(list);
    }
    T_ASSERT(number > 20, "allocations did fail");
    close_db();
    return true;
}

static bool t_delete_out_of_memory(void)
{
    T_ASSERT(open_db(), "database opened");
    int number = 0;
    bool did_fail = true;
    while (did_fail)
    {
        number++;
        reset_rows();
        int64_t deleted = 0;
        fail_alloc_start(number);
        Xx1 *x = orma_deleteFromXx1(o->db);
        if (x != NULL)
        {
            deleted = x->int1Eq(x, 2)->execute(x);
        }
        did_fail = fail_alloc_stop();

        // HINT: only the row with int1 = 2 can be deleted, never all rows
        T_ASSERT_INT_EQ(run_sql("select count(*) from Xx1 where int1<>2"), NUM_ROWS - 1, "other rows are still there");
        T_ASSERT((deleted == 1) || did_fail, "row deleted when nothing failed");
    }
    T_ASSERT(number > 10, "allocations did fail");
    close_db();
    return true;
}

static bool t_update_out_of_memory(void)
{
    T_ASSERT(open_db(), "database opened");
    int number = 0;
    bool did_fail = true;
    while (did_fail)
    {
        number++;
        reset_rows();
        csorma_s *new_text = csb("new");
        fail_alloc_start(number);
        Xx1 *x = orma_updateXx1(o->db);
        if (x != NULL)
        {
            x->txt1Set(x, new_text)->int1Eq(x, 2)->execute(x);
        }
        else
        {
            csorma_str_free(new_text);
        }
        did_fail = fail_alloc_stop();

        T_ASSERT_INT_EQ(run_sql("select count(*) from Xx1 where int1<>2 and txt1='old'"), NUM_ROWS - 1, "other rows are unchanged");
        T_ASSERT_INT_EQ(run_sql("select count(*) from Xx1 where txt1 is NULL"), 0, "no text was lost");
    }
    T_ASSERT(number > 10, "allocations did fail");
    close_db();
    return true;
}

int main(void)
{
    TEST_SUITE("Normal use");
    RUN_TEST(t_insert_select_update_delete);
    RUN_TEST(t_strings_of_many_sizes);
    RUN_TEST(t_random_bytes);
    RUN_TEST(t_threads);
    SUITE_END();

    TEST_SUITE("Wrong use");
    RUN_TEST(t_null_pointers);
    RUN_TEST(t_no_database);
    SUITE_END();

    TEST_SUITE("Out of memory");
    RUN_TEST(t_insert_out_of_memory);
    RUN_TEST(t_select_out_of_memory);
    RUN_TEST(t_delete_out_of_memory);
    RUN_TEST(t_update_out_of_memory);
    SUITE_END();

    return test_summary("Generated table code");
}
