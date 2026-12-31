/*
 * test_sync.c
 *
 * Tests for the "sync aging": the master sends all his friends and groups to
 * the proxy from time to time. A friend or group that was missing in 2 syncs
 * in a row is not used by the master anymore, and the proxy removes it.
 */
#include "toxproxy_test.h"

#include "csorma/sqlite/sqlite3.h"

#define PK_MASTER_HEX "1111111111111111111111111111111111111111111111111111111111111111"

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

/*
 * The master, the friends 0x22 and 0x33, and one group. All of them are in tox and in the database.
 */
static bool start_with_friends_and_group(void)
{
    if (!t_env_start())
    {
        return false;
    }

    t_add_master();

    if ((t_add_friend(0x22) != 1) || (t_add_friend(0x33) != 2))
    {
        return false;
    }

    if (tox_group_new(t_tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, (const uint8_t *)"g", 1, (const uint8_t *)"Some Name",
                      9, NULL) != 0)
    {
        return false;
    }

    // HINT: like a restart of the proxy, that puts all friends and groups into the database
    add_all_friends_to_db(t_tox);
    add_all_groups_to_db(t_tox);
    return true;
}

/*
 * One sync of the master: he sends a group id (not the one of our group), and then the given friends.
 */
static void run_one_sync(bool with_friend_22, bool with_friend_33)
{
    uint8_t packet[TOX_PUBLIC_KEY_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_GROUP_ID_FOR_PROXY;
    memset(packet + 1, 0x44, TOX_GROUP_CHAT_ID_SIZE);
    friend_lossless_packet_cb(t_tox, 0, packet, TOX_GROUP_CHAT_ID_SIZE + 1, NULL);

    if (with_friend_22)
    {
        t_add_friend(0x22);
    }

    if (with_friend_33)
    {
        t_add_friend(0x33);
    }

    // HINT: the sync ends when the master has sent nothing for SYNC_TIMEOUT_SEC seconds
    g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
    check_sync_timeout(t_tox);
}

static bool test_sync_state(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");
    T_ASSERT_INT_EQ(g_sync_state, SYNC_IDLE, "no sync at the start");

    // HINT: without a sync the timeout check does nothing
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from Friend"), 0, "nothing was counted");

    on_group_id_received("4444444444444444444444444444444444444444444444444444444444444444");
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "sync is running");

    // HINT: the master is still sending, so the sync is not over yet
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "sync is still running");
    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from Friend"), 0, "nothing was counted yet");

    g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_IDLE, "sync is over");
    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from Friend"), 2, "2 friends were missing");

    t_env_stop();
    return true;
}

static bool test_friend_is_removed_after_two_missed_syncs(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "3 friends at the start");

    // HINT: sync 1: friend 0x33 is missing for the first time
    run_one_sync(true, false);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "nobody is removed after 1 missed sync");
    T_ASSERT_INT_EQ(query_int("select missed_sync_count from Friend where pubkey like '33%'"), 1, "0x33 missed 1 sync");
    T_ASSERT_INT_EQ(query_int("select missed_sync_count from Friend where pubkey like '22%'"), 0, "0x22 missed nothing");

    // HINT: sync 2: friend 0x33 is missing again and is removed
    run_one_sync(true, false);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 2, "0x33 is removed from tox");
    T_ASSERT_INT_EQ(t_count_friends(), 2, "0x33 is removed from the database");
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where pubkey like '33%'"), 0, "it was really 0x33");
    T_ASSERT_TRUE(is_master_friendnumber(t_tox, 0), "the master is still friend 0");

    t_env_stop();
    return true;
}

static bool test_friend_that_comes_back_is_kept(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");

    // HINT: missing, there again, missing, there again: never 2 times in a row
    run_one_sync(true, false);
    run_one_sync(true, true);
    T_ASSERT_INT_EQ(query_int("select missed_sync_count from Friend where pubkey like '33%'"), 0, "counter starts again");
    run_one_sync(true, false);
    run_one_sync(true, true);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "nobody is removed");
    T_ASSERT_INT_EQ(t_count_friends(), 3, "all friends are still in the database");

    t_env_stop();
    return true;
}

static bool test_master_is_never_removed(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");

    // HINT: the master never sends his own key in a sync
    for (int i = 0; i < 5; i++)
    {
        run_one_sync(false, false);
    }

    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 1, "only the master is left in tox");
    T_ASSERT_INT_EQ(t_count_friends(), 1, "only the master is left in the database");
    T_ASSERT_TRUE(is_master(PK_MASTER_HEX), "the master is still the master");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), 0, "the master is still friend 0");

    t_env_stop();
    return true;
}

static bool test_group_is_left_after_two_missed_syncs(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "1 group at the start");

    run_one_sync(true, true);
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "the group is kept after 1 missed sync");
    T_ASSERT_INT_EQ(query_int("select missed_sync_count from \"Group\""), 1, "the group missed 1 sync");

    run_one_sync(true, true);
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 0, "the group was left");
    T_ASSERT_INT_EQ(t_count_groups(), 0, "the group is removed from the database");

    t_env_stop();
    return true;
}

static bool test_group_in_sync_is_kept(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");
    char group_id_hex[(TOX_GROUP_CHAT_ID_SIZE * 2) + 1];
    CLEAR(group_id_hex);
    getGroupIdHex_groupnumber(t_tox, 0, group_id_hex);

    for (int i = 0; i < 4; i++)
    {
        on_group_id_received(group_id_hex);
        g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
        check_sync_timeout(t_tox);
    }

    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "a group that the master still has is kept");
    T_ASSERT_INT_EQ(t_count_groups(), 1, "and it stays in the database");

    t_env_stop();
    return true;
}

static bool test_damaged_rows_are_removed(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");

    // HINT: rows from a damaged database: much too long, not hex, too short.
    //       they must not overflow the 32 byte buffers for the ids, and they are deleted
    char long_hex[300];
    memset(long_hex, 'A', sizeof(long_hex) - 1);
    long_hex[sizeof(long_hex) - 1] = '\0';
    const char *damaged[] = {long_hex, "this is not hex and has no meaning at all, but it is long enough..", "ABCD", "x"};

    for (size_t i = 0; i < (sizeof(damaged) / sizeof(damaged[0])); i++)
    {
        Group *g = orma_new_Group(o->db);
        g->groupid = csb(damaged[i]);
        g->missed_sync_count = 5;
        orma_insertIntoGroup(g);
        orma_free_Group(g);

        Friend *f = orma_new_Friend(o->db);
        f->pubkey = csb(damaged[i]);
        f->missed_sync_count = 5;
        orma_insertIntoFriend(f);
        orma_free_Friend(f);
    }

    T_ASSERT_INT_EQ(t_count_groups(), 5, "4 damaged groups were added");
    T_ASSERT_INT_EQ(t_count_friends(), 7, "4 damaged friends were added");

    db_process_old_sync_items(t_tox);
    T_ASSERT_INT_EQ(t_count_groups(), 1, "damaged groups are deleted");
    // HINT: the row "x" stays, because rows with a key of 1 or 2 characters are never deleted one by one
    T_ASSERT_INT_EQ(t_count_friends(), 4, "damaged friends are deleted");
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "the real friends are untouched");
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "the real group is untouched");

    t_env_stop();
    return true;
}

static bool test_friend_from_packet_is_in_db_at_once(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_count_friends(), 1, "only the master at the start");

    // HINT: no restart of the proxy and no add_all_friends_to_db() here
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend added in tox");
    T_ASSERT_INT_EQ(t_count_friends(), 2, "the friend has a row in the database at once");
    T_ASSERT_INT_EQ(query_int("select is_master from Friend where pubkey like '22%'"), 0, "he is not the master");
    T_ASSERT_INT_EQ(query_int("select sync_seen from Friend where pubkey like '22%'"), 1, "he is marked as seen");

    // HINT: the same key again (the apps send it every time the friend comes online) adds no second row
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "still friend 1");
    T_ASSERT_INT_EQ(t_count_friends(), 2, "still 2 rows");

    // HINT: the own key of the proxy can not be a friend. it must not get a row
    uint8_t packet[TOX_PUBLIC_KEY_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY;
    tox_self_get_public_key(t_tox, packet + 1);
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_INT_EQ(t_count_friends(), 2, "no row for a key that is no friend");

    t_env_stop();
    return true;
}

static bool test_friend_from_packet_is_removed_without_restart(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 0x22");
    T_ASSERT_INT_EQ(t_add_friend(0x33), 2, "friend 0x33");

    // HINT: the master has dropped friend 0x33, and sends only 0x22 from now on
    run_one_sync(true, false);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "still there after 1 missed sync");
    run_one_sync(true, false);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 2, "0x33 is removed from tox after 2 missed syncs");
    T_ASSERT_INT_EQ(t_count_friends(), 2, "and from the database");
    T_ASSERT_INT_EQ(query_int("select count(*) from Friend where pubkey like '22%'"), 1, "0x22 is kept");

    t_env_stop();
    return true;
}

static bool test_single_friend_key_does_not_start_a_sync(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");

    // HINT: the apps send the key of 1 friend whenever that friend comes online. that is no sync.
    //       if it were one, all other friends and all groups would look missing each time
    for (int i = 0; i < 5; i++)
    {
        t_add_friend(0x22);
        T_ASSERT_INT_EQ(g_sync_state, SYNC_IDLE, "a single friend key starts no sync");
        g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
        check_sync_timeout(t_tox);
    }

    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from Friend"), 0, "no friend was counted as missing");
    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from \"Group\""), 0, "no group was counted as missing");
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "all friends are still there");
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "the group is still there");

    t_env_stop();
    return true;
}

static bool test_friend_keys_keep_the_sync_open(void)
{
    T_ASSERT_TRUE(start_with_friends_and_group(), "test environment");

    // HINT: the master sends a group id, that starts the sync
    on_group_id_received("4444444444444444444444444444444444444444444444444444444444444444");
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "sync is running");

    // HINT: the last group id is long ago, but a friend key has just come in. the sync is not over
    g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
    t_add_friend(0x22);
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "a friend key keeps the sync open");

    g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
    t_add_friend(0x33);
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "the next friend key too");

    // HINT: now nothing comes anymore, and the sync ends. both friends were seen
    g_last_received_time = time(NULL) - SYNC_TIMEOUT_SEC - 1;
    check_sync_timeout(t_tox);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_IDLE, "sync is over");
    T_ASSERT_INT_EQ(query_int("select sum(missed_sync_count) from Friend"), 0, "no friend was counted as missing");

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("sync aging");
    RUN_TEST(test_sync_state);
    RUN_TEST(test_friend_is_removed_after_two_missed_syncs);
    RUN_TEST(test_friend_that_comes_back_is_kept);
    RUN_TEST(test_master_is_never_removed);
    RUN_TEST(test_group_is_left_after_two_missed_syncs);
    RUN_TEST(test_group_in_sync_is_kept);
    RUN_TEST(test_damaged_rows_are_removed);
    RUN_TEST(test_friend_from_packet_is_in_db_at_once);
    RUN_TEST(test_friend_from_packet_is_removed_without_restart);
    RUN_TEST(test_single_friend_key_does_not_start_a_sync);
    RUN_TEST(test_friend_keys_keep_the_sync_open);
    SUITE_END();
    return test_summary("sync aging");
}
