/*
 * test_master.c
 *
 * Tests for the master of the proxy (the owner), and for the control packets
 * that only the master may send to the proxy.
 */
#include "toxproxy_test.h"

#define PK_MASTER_HEX "1111111111111111111111111111111111111111111111111111111111111111"
#define PK_FRIEND_HEX "2222222222222222222222222222222222222222222222222222222222222222"

static bool test_first_friend_is_master(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    T_ASSERT_INT_EQ(get_master_friend_num(NULL), -1, "no tox");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), -2, "no friends yet");
    // HINT: without friends there is nothing to check, so this comes back
    check_if_master_is_friend_zero(t_tox);

    t_add_master();
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 1, "1 friend in tox");
    T_ASSERT_TRUE(is_master(PK_MASTER_HEX), "first friend is the master");
    T_ASSERT_TRUE(is_master_friendnumber(t_tox, 0), "friend 0 is the master");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), 0, "master is friend number 0");
    T_ASSERT_INT_EQ(t_count_friends(), 1, "master is in the database");
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata was written");
    check_if_master_is_friend_zero(t_tox);

    char hex[T_PK_HEX_LEN + 1];
    CLEAR(hex);
    getPubKeyHex_friendnumber(t_tox, 0, hex);
    T_ASSERT_STR_EQ(hex, PK_MASTER_HEX, "public key of friend 0");

    t_env_stop();
    return true;
}

static bool test_second_friend_request_is_ignored(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();

    // HINT: once there is a master, nobody else can become a friend with a friend request
    uint8_t pk_other[TOX_PUBLIC_KEY_SIZE];
    t_make_pk(pk_other, 0x22);
    friend_request_cb(t_tox, pk_other, (const uint8_t *)"let me in", 9, NULL);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 1, "still 1 friend in tox");
    T_ASSERT_INT_EQ(t_count_friends(), 1, "still 1 friend in the database");
    T_ASSERT_FALSE(is_master(PK_FRIEND_HEX), "the other one is not the master");
    T_ASSERT_TRUE(is_master(PK_MASTER_HEX), "the master is still the master");

    t_env_stop();
    return true;
}

static bool test_master_key_damaged(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();

    // HINT: the key in the database is not a public key. no friend can be found for it, and nothing may crash
    add_master("this is not hex");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), -3, "not hex");
    add_master("11");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), -3, "too short");
    add_master("9999999999999999999999999999999999999999999999999999999999999999");
    T_ASSERT_INT_EQ(get_master_friend_num(t_tox), -3, "a key that is no friend");

    t_env_stop();
    return true;
}

static void check_master_with_wrong_key(void)
{
    add_master("9999999999999999999999999999999999999999999999999999999999999999");
    check_if_master_is_friend_zero(t_tox);
}

static bool test_master_must_be_friend_zero(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    // HINT: when the master is not a friend, the proxy stops with exit code 128
    T_ASSERT_INT_EQ(t_exit_code_of(check_master_with_wrong_key), 128, "master is no friend: stop");
    t_env_stop();
    return true;
}

static void check_master_is_friend_one(void)
{
    add_master(PK_FRIEND_HEX);
    check_if_master_is_friend_zero(t_tox);
}

static bool test_master_is_not_friend_zero(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 1 added");
    // HINT: when the master is another friend than number 0, the proxy stops with exit code 129
    T_ASSERT_INT_EQ(t_exit_code_of(check_master_is_friend_one), 129, "master is friend 1: stop");
    t_env_stop();
    return true;
}

static bool test_packet_add_friend(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();

    uint8_t packet[TOX_PUBLIC_KEY_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY;
    t_make_pk(packet + 1, 0x22);

    // HINT: a packet with a wrong size is ignored
    friend_lossless_packet_cb(t_tox, 0, packet, TOX_PUBLIC_KEY_SIZE, NULL);
    friend_lossless_packet_cb(t_tox, 0, packet, 2, NULL);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 1, "no friend added by wrong packets");

    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 2, "friend added");
    T_ASSERT_FALSE(is_master_friendnumber(t_tox, 1), "new friend is not the master");

    // HINT: the same packet again must not add the friend twice
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 2, "still 2 friends");

    add_all_friends_to_db(t_tox);
    T_ASSERT_INT_EQ(t_count_friends(), 2, "both are in the database");

    t_env_stop();
    return true;
}

static bool test_packet_from_other_friend_is_ignored(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 1 added");

    // HINT: friend 1 is not the master. he must not be able to add friends or set the push token
    uint8_t packet[TOX_PUBLIC_KEY_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY;
    t_make_pk(packet + 1, 0x33);
    friend_lossless_packet_cb(t_tox, 1, packet, sizeof(packet), NULL);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 2, "no friend added");

    uint8_t token_packet[40];
    memset(token_packet, 'a', sizeof(token_packet));
    token_packet[0] = CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN;
    friend_lossless_packet_cb(t_tox, 1, token_packet, sizeof(token_packet), NULL);
    T_ASSERT_PTR_NULL(NOTIFICATION__device_token, "no token set");

    packet[0] = TOXUTIL_CAPABILITIES_PACKET_ID;
    friend_lossless_packet_cb(t_tox, 1, packet, 5, NULL);

    t_env_stop();
    return true;
}

static void kill_switch_from_friend_one(void)
{
    uint8_t packet[1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH;
    friend_lossless_packet_cb(t_tox, 1, packet, sizeof(packet), NULL);
}

static void kill_switch_from_master(void)
{
    uint8_t packet[1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH;
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
}

static bool test_packet_kill_switch(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 1 added");
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata exists");

    // HINT: only the master can use the kill switch
    T_ASSERT_INT_EQ(t_exit_code_of(kill_switch_from_friend_one), 99, "friend 1 can not stop the proxy");
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata is still there");

    T_ASSERT_INT_EQ(t_exit_code_of(kill_switch_from_master), 0, "the master stops the proxy");
    T_ASSERT_FALSE(file_exists(savedata_filename), "savedata was deleted");

    t_env_stop();
    return true;
}

static bool test_packet_push_token(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();

    const char *token = "https://push.example/abc";
    uint8_t packet[NOTI__device_token_max_len + 10];
    memset(packet, 'z', sizeof(packet));
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN;
    memcpy(packet + 1, token, strlen(token));

    // HINT: too short and too long packets are ignored
    friend_lossless_packet_cb(t_tox, 0, packet, NOTI__device_token_min_len, NULL);
    friend_lossless_packet_cb(t_tox, 0, packet, NOTI__device_token_max_len, NULL);
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_PTR_NULL(NOTIFICATION__device_token, "no token from wrong packets");

    friend_lossless_packet_cb(t_tox, 0, packet, strlen(token) + 1, NULL);
    T_ASSERT_PTR_NOT_NULL(NOTIFICATION__device_token, "token is set");
    T_ASSERT_STR_EQ(NOTIFICATION__device_token, token, "token text, without the packet id and without garbage");

    // HINT: the longest token that is allowed
    friend_lossless_packet_cb(t_tox, 0, packet, NOTI__device_token_max_len - 1, NULL);
    T_ASSERT_INT_EQ(strlen(NOTIFICATION__device_token), NOTI__device_token_max_len - 2, "longest token");

    t_env_stop();
    return true;
}

static bool test_packet_group_id(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();

    uint8_t packet[TOX_GROUP_CHAT_ID_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_GROUP_ID_FOR_PROXY;
    memset(packet + 1, 0x44, TOX_GROUP_CHAT_ID_SIZE);

    friend_lossless_packet_cb(t_tox, 0, packet, 5, NULL);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_IDLE, "wrong size: no sync started");

    // HINT: the first group id of the master starts a sync
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_INT_EQ(g_sync_state, SYNC_RECEIVING, "sync started");
    T_ASSERT_TRUE(g_last_received_time > 0, "time of the last id is set");

    t_env_stop();
    return true;
}

static bool test_packet_strange_input(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    uint8_t packet[5];
    memset(packet, 0, sizeof(packet));

    // HINT: none of these may crash
    friend_lossless_packet_cb(t_tox, 0, packet, 0, NULL);
    friend_lossless_packet_cb(t_tox, 0, NULL, 0, NULL);
    friend_lossless_packet_cb(t_tox, 0, NULL, 5, NULL);
    packet[0] = TOXUTIL_CAPABILITIES_PACKET_ID;
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    packet[0] = 99;
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    T_ASSERT_TRUE(t_log_contains("received unexpected ControlProxyMessageType:id=99"), "unknown packet is logged");
    // HINT: a friend number that does not exist
    friend_lossless_packet_cb(t_tox, 12345, packet, sizeof(packet), NULL);

    for (int type = 0; type < 256; type++)
    {
        if (type != CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH)
        {
            packet[0] = (uint8_t)type;
            friend_lossless_packet_cb(t_tox, 0, packet, 1, NULL);
        }
    }

    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 1, "nothing was added");

    t_env_stop();
    return true;
}

static bool test_master_online_state(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 1 added");

    friendlist_onConnectionChange(t_tox, 0, TOX_CONNECTION_UDP, NULL);
    T_ASSERT_TRUE(masterIsOnline, "master came online");
    // HINT: another friend going offline does not change the state of the master
    friendlist_onConnectionChange(t_tox, 1, TOX_CONNECTION_NONE, NULL);
    T_ASSERT_TRUE(masterIsOnline, "master is still online");
    friendlist_onConnectionChange(t_tox, 0, TOX_CONNECTION_NONE, NULL);
    T_ASSERT_FALSE(masterIsOnline, "master went offline");
    friendlist_onConnectionChange(t_tox, 1, TOX_CONNECTION_TCP, NULL);
    T_ASSERT_FALSE(masterIsOnline, "a friend coming online is not the master");
    friendlist_onConnectionChange(t_tox, 0, TOX_CONNECTION_TCP, NULL);
    T_ASSERT_TRUE(masterIsOnline, "master came online with TCP");

    t_env_stop();
    return true;
}

static bool test_own_connection_status(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    self_connection_status_cb(t_tox, TOX_CONNECTION_UDP, NULL);
    T_ASSERT_INT_EQ(my_connection_status, TOX_CONNECTION_UDP, "online with UDP");
    self_connection_status_cb(t_tox, TOX_CONNECTION_TCP, NULL);
    T_ASSERT_INT_EQ(my_connection_status, TOX_CONNECTION_TCP, "online with TCP");
    self_connection_status_cb(t_tox, TOX_CONNECTION_NONE, NULL);
    T_ASSERT_INT_EQ(my_connection_status, TOX_CONNECTION_NONE, "offline");
    T_ASSERT_TRUE(my_last_online_ts > 0, "going offline sets the time for the next bootstrap");
    T_ASSERT_TRUE(t_log_contains("Connection Status changed to: Offline"), "offline is in the log");

    // HINT: the helper script does not exist in the test directory. that is no error
    on_start();

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("master and control packets");
    RUN_TEST(test_first_friend_is_master);
    RUN_TEST(test_second_friend_request_is_ignored);
    RUN_TEST(test_master_key_damaged);
    RUN_TEST(test_master_must_be_friend_zero);
    RUN_TEST(test_master_is_not_friend_zero);
    RUN_TEST(test_packet_add_friend);
    RUN_TEST(test_packet_from_other_friend_is_ignored);
    RUN_TEST(test_packet_kill_switch);
    RUN_TEST(test_packet_push_token);
    RUN_TEST(test_packet_group_id);
    RUN_TEST(test_packet_strange_input);
    RUN_TEST(test_master_online_state);
    RUN_TEST(test_own_connection_status);
    SUITE_END();
    return test_summary("master and control packets");
}
