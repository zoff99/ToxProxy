/*
 * test_db.c
 *
 * Tests for the database: the schema, and the small functions that read and
 * write friends, groups, the master and the push token.
 */
#include "toxproxy_test.h"

#include "csorma/sqlite/sqlite3.h"

/*
 * Run a SQL query that returns one number.
 *
 * return: the number, or -1 on any error
 */
static int query_int(const char *sql)
{
    int result = -1;
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(o->db, sql, -1, &stmt, NULL) == SQLITE_OK)
    {
        if (sqlite3_step(stmt) == SQLITE_ROW)
        {
            result = sqlite3_column_int(stmt, 0);
        }
    }

    sqlite3_finalize(stmt);
    return result;
}

static bool test_schema_tables(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    const char *tables[] = {"Friend", "Group", "Group_message", "Lov", "Message", "Self"};

    for (size_t i = 0; i < (sizeof(tables) / sizeof(tables[0])); i++)
    {
        char sql[200];
        snprintf(sql, sizeof(sql), "select count(*) from sqlite_master where type='table' and name='%s'", tables[i]);
        T_ASSERT_INT_EQ(query_int(sql), 1, tables[i]);
    }

    T_ASSERT_INT_EQ(query_int("select count(*) from sqlite_master where type='index' and name like 'index_%'"), 6,
                    "6 indexes");
    T_ASSERT_INT_EQ(query_int("select value from Lov where key='db_version'"), (int)ORMA_TARGET_DB_SCHEMA,
                    "schema version");
    // HINT: these columns were added by the schema upgrades 2 and 3
    T_ASSERT_INT_EQ(query_int("select count(missed_sync_count) + count(sync_seen) from \"Group\""), 0,
                    "new columns of Group");
    T_ASSERT_INT_EQ(query_int("select count(missed_sync_count) + count(sync_seen) from Friend"), 0,
                    "new columns of Friend");

    t_env_stop();
    return true;
}

static bool test_schema_reopen_keeps_data(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    add_friend_to_db("AA11", 4, false);
    T_ASSERT_INT_EQ(t_count_friends(), 1, "1 friend saved");

    // HINT: like a restart of the proxy: the schema upgrade must not run again or delete anything
    shutdown_db();
    create_db();
    T_ASSERT_INT_EQ(t_count_friends(), 1, "friend is still there");
    T_ASSERT_INT_EQ(query_int("select value from Lov where key='db_version'"), (int)ORMA_TARGET_DB_SCHEMA,
                    "schema version");
    T_ASSERT_INT_EQ(query_int("select count(*) from Lov where key='db_version'"), 1, "only 1 version row");

    t_env_stop();
    return true;
}

static bool test_run_sql(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    run_sql("test statement", "insert into Lov (key, value) values ('k1', 'v1'); insert into Lov (key, value) values ('k2', 'v2');");
    T_ASSERT_INT_EQ(query_int("select count(*) from Lov where key in ('k1', 'k2')"), 2, "both statements ran");
    T_ASSERT_TRUE(t_log_contains("test statement"), "description is in the log");
    // HINT: broken SQL must not crash
    run_sql("broken statement", "this is not sql");
    t_env_stop();
    return true;
}

static bool test_friends_in_db(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    const char *pk1 = "1111111111111111111111111111111111111111111111111111111111111111";
    const char *pk2 = "2222222222222222222222222222222222222222222222222222222222222222";

    add_friend_to_db(pk1, T_PK_HEX_LEN, true);
    add_friend_to_db(pk2, T_PK_HEX_LEN, false);
    // HINT: the same friend again is refused by the database (unique key), and must not crash
    add_friend_to_db(pk2, T_PK_HEX_LEN, false);
    T_ASSERT_INT_EQ(t_count_friends(), 2, "2 friends");
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where is_master = 1"), 1, "1 master");

    update_friend_timestamp_in_db(pk2, T_PK_HEX_LEN, 4242);
    T_ASSERT_INT_EQ(query_int("select last_update_timestamp from Friend where is_master = 0"), 4242, "timestamp");

    db_mark_friend_as_seen(pk2);
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where sync_seen = 1"), 1, "1 friend seen");
    update_all_friends_sync_seen_zero_in_db();
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where sync_seen = 1"), 0, "nobody seen");

    run_sql("null timestamps", "update Friend set last_update_timestamp = NULL");
    default_friends_timestamp_in_db();
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where last_update_timestamp = 1"), 2, "default timestamp");

    t_env_stop();
    return true;
}

static bool test_groups_in_db(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    const char *g1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const char *g2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    add_group_to_db(g1, T_PK_HEX_LEN);
    add_group_to_db(g2, T_PK_HEX_LEN);
    add_group_to_db(g2, T_PK_HEX_LEN);
    T_ASSERT_INT_EQ(t_count_groups(), 2, "2 groups");

    update_group_timestamp_in_db(g1, T_PK_HEX_LEN, 777);
    T_ASSERT_INT_EQ(query_int("select count(*) from \"Group\" where last_update_timestamp = 777"), 1, "timestamp");

    db_mark_group_as_seen(g1);
    T_ASSERT_INT_EQ(query_int("select count(*) from \"Group\" where sync_seen = 1"), 1, "1 group seen");
    db_prepare_new_sync();
    T_ASSERT_INT_EQ(query_int("select count(*) from \"Group\" where sync_seen = 1"), 0, "no group seen");

    run_sql("null timestamps", "update \"Group\" set last_update_timestamp = NULL");
    default_group_timestamp_in_db();
    T_ASSERT_INT_EQ(query_int("select count(*) from \"Group\" where last_update_timestamp = 1"), 2, "default timestamp");

    t_env_stop();
    return true;
}

static bool test_master_in_db(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    const char *pk = "1111111111111111111111111111111111111111111111111111111111111111";
    const char *other = "2222222222222222222222222222222222222222222222222222222222222222";
    char buf[T_PK_HEX_LEN + 1];

    memset(buf, 'x', sizeof(buf));
    get_master_pubkey_hex(buf, sizeof(buf));
    T_ASSERT_STR_EQ(buf, "", "no master yet: empty string");
    T_ASSERT_FALSE(is_master(pk), "nobody is master yet");

    add_master(pk);
    T_ASSERT_TRUE(is_master(pk), "master is known");
    T_ASSERT_FALSE(is_master(other), "another key is not the master");
    T_ASSERT_FALSE(is_master(""), "empty key is not the master");

    get_master_pubkey_hex(buf, sizeof(buf));
    T_ASSERT_STR_EQ(buf, pk, "master key is read back");

    // HINT: a buffer that is too small gets an empty string and no overflow
    char small[11];
    memset(small, 'x', sizeof(small));
    get_master_pubkey_hex(small, 10);
    T_ASSERT_STR_EQ(small, "", "key does not fit: empty string");
    T_ASSERT_INT_EQ(small[10], 'x', "nothing written behind the buffer");

    // HINT: these must not crash
    get_master_pubkey_hex(NULL, 10);
    get_master_pubkey_hex(buf, 0);

    t_env_stop();
    return true;
}

static bool test_master_in_db_too_long(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: a damaged database could hold a value that is longer than a public key
    char long_key[300];
    memset(long_key, 'A', sizeof(long_key) - 1);
    long_key[sizeof(long_key) - 1] = '\0';
    add_master(long_key);

    char buf[T_PK_HEX_LEN + 1 + 8];
    memset(buf, 'x', sizeof(buf));
    get_master_pubkey_hex(buf, T_PK_HEX_LEN + 1);
    T_ASSERT_STR_EQ(buf, "", "a key that is too long is not copied");
    T_ASSERT_INT_EQ(buf[T_PK_HEX_LEN + 1], 'x', "nothing written behind the buffer");

    t_env_stop();
    return true;
}

static bool test_push_token_in_db(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    read_token_from_db();
    T_ASSERT_PTR_NULL(NOTIFICATION__device_token, "no token yet");

    add_token("https://push.example/first");
    read_token_from_db();
    T_ASSERT_PTR_NOT_NULL(NOTIFICATION__device_token, "token loaded");
    T_ASSERT_STR_EQ(NOTIFICATION__device_token, "https://push.example/first", "first token");

    // HINT: a new token replaces the old one, there is always only 1 row
    add_token("https://push.example/second");
    read_token_from_db();
    T_ASSERT_STR_EQ(NOTIFICATION__device_token, "https://push.example/second", "second token");
    T_ASSERT_INT_EQ(query_int("select count(*) from Lov where key='PUSHTOKEN'"), 1, "1 token row");

    // HINT: a token of only 2 characters is not used, the old one stays
    add_token("ab");
    read_token_from_db();
    T_ASSERT_STR_EQ(NOTIFICATION__device_token, "https://push.example/second", "short token is ignored");

    t_env_stop();
    return true;
}

static bool test_own_toxid_in_db(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    // HINT: t_env_start() has already saved the ToxID once
    T_ASSERT_INT_EQ(query_int("select count(*) from Self"), 1, "1 row");
    T_ASSERT_INT_EQ(query_int("select length(toxid) from Self"), TOX_ADDRESS_SIZE * 2, "ToxID as hex");
    T_ASSERT_TRUE(t_log_contains("inserted toxid"), "first time: inserted");

    // HINT: the master must survive a restart
    add_master("1111111111111111111111111111111111111111111111111111111111111111");
    char toxid[(TOX_ADDRESS_SIZE * 2) + 1];
    CLEAR(toxid);
    save_own_toxid(t_tox, toxid, sizeof(toxid));
    T_ASSERT_INT_EQ(strlen(toxid), TOX_ADDRESS_SIZE * 2, "ToxID is returned");
    T_ASSERT_INT_EQ(query_int("select count(*) from Self"), 1, "still 1 row");
    T_ASSERT_TRUE(t_log_contains("updated toxid"), "second time: updated");
    T_ASSERT_TRUE(is_master("1111111111111111111111111111111111111111111111111111111111111111"), "master is kept");

    // HINT: a row of another ToxID (like from an old savedata file) is removed
    run_sql("other toxid", "insert into Self (toxid, master_pubkey) values ('OLDTOXID', 'OLDMASTER')");
    save_own_toxid(t_tox, toxid, sizeof(toxid));
    T_ASSERT_INT_EQ(query_int("select count(*) from Self"), 1, "old row is gone");
    T_ASSERT_FALSE(is_master("OLDMASTER"), "old master is gone");

    // HINT: the ToxID is also written into 2 text files
    size_t size = 0;
    char *text = (char *)read_whole_file(my_toxid_filename_txt, &size);
    T_ASSERT_PTR_NOT_NULL(text, "toxid.txt");
    T_ASSERT_STR_EQ(text, toxid, "content of toxid.txt");
    free(text);
    T_ASSERT_TRUE(file_exists(my_toxid_filename_txt2), "db/toxid.txt");

    t_env_stop();
    return true;
}

static bool test_database_can_not_be_opened(void);

static void create_db_in_missing_directory(void)
{
    save_dir = "./no_such_directory/deeper/";
    create_db();
}

static bool test_database_can_not_be_opened(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    // HINT: without a database nothing works, so the proxy stops with exit code 131. it must not crash
    const int code = t_exit_code_of(create_db_in_missing_directory);
    T_ASSERT_TRUE((code == 131) || (code == 99), "clean stop, or csorma could open it anyway");
    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("database");
    RUN_TEST(test_schema_tables);
    RUN_TEST(test_schema_reopen_keeps_data);
    RUN_TEST(test_run_sql);
    RUN_TEST(test_friends_in_db);
    RUN_TEST(test_groups_in_db);
    RUN_TEST(test_master_in_db);
    RUN_TEST(test_master_in_db_too_long);
    RUN_TEST(test_push_token_in_db);
    RUN_TEST(test_own_toxid_in_db);
    RUN_TEST(test_database_can_not_be_opened);
    SUITE_END();
    return test_summary("database");
}
