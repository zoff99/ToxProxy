/*
 * test_groups.c
 *
 * Tests for group chats: messages in a group are saved for the master, and
 * the proxy uses a random name in every group.
 */
#include "toxproxy_test.h"

static uint32_t t_group = UINT32_MAX;
static uint32_t t_self_peer = UINT32_MAX;

/*
 * Start the test environment with a master and one group. The proxy itself is the only peer in the group.
 */
static bool start_with_group(const char *own_name)
{
    if (!t_env_start())
    {
        return false;
    }

    t_add_master();
    t_group = tox_group_new(t_tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, (const uint8_t *)"test group", 10,
                            (const uint8_t *)own_name, strlen(own_name), NULL);

    if (t_group == UINT32_MAX)
    {
        return false;
    }

    t_self_peer = tox_group_self_get_peer_id(t_tox, t_group, NULL);
    return true;
}

/*
 * Copy the newest saved group message into the buffers.
 */
static void newest_group_message(char *datahex, char *wrapped, char *groupid, char *peer, int *message_id, size_t size)
{
    datahex[0] = '\0';
    wrapped[0] = '\0';
    groupid[0] = '\0';
    peer[0] = '\0';
    *message_id = -1;
    Group_message *p = orma_selectFromGroup_message(o->db);
    Group_messageList *pl = p->orderByidDesc(p)->toList(p);

    if ((pl != NULL) && (pl->items > 0))
    {
        snprintf(datahex, size, "%s", (const char *)pl->l[0]->datahex->s);
        snprintf(wrapped, size, "%s", (const char *)pl->l[0]->wrappeddatahex->s);
        snprintf(groupid, size, "%s", (const char *)pl->l[0]->groupid->s);
        snprintf(peer, size, "%s", (const char *)pl->l[0]->peerpubkey->s);
        *message_id = (int)pl->l[0]->message_id;
    }

    orma_free_Group_messageList(pl);
}

static char g_datahex[8000];
static char g_wrapped[8000];
static char g_groupid[8000];
static char g_peer[8000];

static bool test_group_message_is_saved(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    int message_id = 0;

    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"hello group", 11,
                           0x01020304, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 1, "group message is saved");

    newest_group_message(g_datahex, g_wrapped, g_groupid, g_peer, &message_id, sizeof(g_datahex));
    T_ASSERT_STR_EQ(g_datahex, "68656C6C6F2067726F7570", "text of the message as hex");
    T_ASSERT_INT_EQ(message_id, 0x01020304, "message id");
    T_ASSERT_INT_EQ(strlen(g_groupid), TOX_GROUP_CHAT_ID_SIZE * 2, "group id as hex");
    T_ASSERT_INT_EQ(strlen(g_peer), TOX_GROUP_PEER_PUBLIC_KEY_SIZE * 2, "public key of the peer as hex");

    char expected_group_id[(TOX_GROUP_CHAT_ID_SIZE * 2) + 1];
    CLEAR(expected_group_id);
    getGroupIdHex_groupnumber(t_tox, t_group, expected_group_id);
    T_ASSERT_STR_EQ(g_groupid, expected_group_id, "id of the group");

    // HINT: the end of the wrapped message for the master is: the public key of the peer as
    //       hex text, the message id as 8 hex digits, a ":" and then the text.
    //       all of that is saved as hex again, so "01020304:hello group" looks like this:
    const char *expected_tail = "30313032303330343A68656C6C6F2067726F7570";
    T_ASSERT_TRUE(strlen(g_wrapped) > strlen(expected_tail), "wrapped message is long enough");
    T_ASSERT_STR_EQ(g_wrapped + strlen(g_wrapped) - strlen(expected_tail), expected_tail, "message id and text");

    t_env_stop();
    return true;
}

static bool test_group_message_id_format(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    int message_id = 0;

    // HINT: the message id is always 8 lowercase hex digits, with leading zeros
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"z", 1, 0xfffffffe, NULL);
    newest_group_message(g_datahex, g_wrapped, g_groupid, g_peer, &message_id, sizeof(g_datahex));
    T_ASSERT_STR_EQ(g_wrapped + strlen(g_wrapped) - 20, "66666666666666653A7A", "fffffffe:z");

    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"z", 1, 0x1a, NULL);
    newest_group_message(g_datahex, g_wrapped, g_groupid, g_peer, &message_id, sizeof(g_datahex));
    T_ASSERT_STR_EQ(g_wrapped + strlen(g_wrapped) - 20, "30303030303031613A7A", "0000001a:z");

    t_env_stop();
    return true;
}

static bool test_group_message_sizes(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    int message_id = 0;

    // HINT: an empty message. the buffer for the text ends right after the ":" then
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"", 0, 7, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 1, "empty message is saved");
    newest_group_message(g_datahex, g_wrapped, g_groupid, g_peer, &message_id, sizeof(g_datahex));
    T_ASSERT_STR_EQ(g_datahex, "", "empty text");
    T_ASSERT_STR_EQ(g_wrapped + strlen(g_wrapped) - 18, "30303030303030373A", "00000007: and nothing after it");

    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, NULL, 0, 8, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 2, "empty message without a buffer is saved");

    // HINT: the longest message that a group allows
    uint8_t big[TOX_GROUP_MAX_MESSAGE_LENGTH + 1];
    memset(big, 'm', sizeof(big));
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, big, TOX_GROUP_MAX_MESSAGE_LENGTH, 9, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 3, "longest message is saved");
    newest_group_message(g_datahex, g_wrapped, g_groupid, g_peer, &message_id, sizeof(g_datahex));
    T_ASSERT_INT_EQ(strlen(g_datahex), TOX_GROUP_MAX_MESSAGE_LENGTH * 2, "whole text is saved");

    // HINT: these are ignored
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, big, sizeof(big), 10, NULL);
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, NULL, 5, 11, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 3, "too long message and missing buffer are ignored");

    t_env_stop();
    return true;
}

static bool test_group_message_unknown_sender(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    group_message_callback(t_tox, t_group, 12345, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"bad peer", 8, 1, NULL);
    group_message_callback(t_tox, 777, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"bad group", 9, 2, NULL);
    T_ASSERT_INT_EQ(t_count_group_messages(), 0, "messages of unknown peers and groups are not saved");
    t_env_stop();
    return true;
}

static bool test_group_message_asks_for_push(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    add_token("https://push.example/abc");
    read_token_from_db();

    masterIsOnline = true;
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"a", 1, 1, NULL);
    T_ASSERT_INT_EQ(need_send_notification, 0, "master is online: no push");

    masterIsOnline = false;
    group_message_callback(t_tox, t_group, t_self_peer, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"b", 1, 2, NULL);
    T_ASSERT_INT_EQ(need_send_notification, 1, "master is offline: push is wanted");

    // HINT: at startup, waiting group messages also ask for a push
    need_send_notification = 0;
    ping_push_service_if_group_messages_wait();
    T_ASSERT_INT_EQ(need_send_notification, 1, "waiting group messages ask for a push");

    t_env_stop();
    return true;
}

static bool test_no_push_without_group_messages(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    add_token("https://push.example/abc");
    read_token_from_db();
    ping_push_service_if_group_messages_wait();
    T_ASSERT_INT_EQ(need_send_notification, 0, "no group messages: no push");
    t_env_stop();
    return true;
}

static bool test_random_peer_name(void)
{
    char name[RANDOM_PEER_NAME_SIZE];
    char other[RANDOM_PEER_NAME_SIZE];
    bool found_other_name = false;

    T_ASSERT_INT_EQ(sodium_init() >= 0, 1, "libsodium");
    CLEAR(name);
    make_random_peer_name(name, sizeof(name));
    T_ASSERT_TRUE(strlen(name) >= 3, "name is not empty");
    T_ASSERT_PTR_NOT_NULL(strchr(name, ' '), "first name, a space, last name");
    T_ASSERT_TRUE(strlen(name) <= TOX_MAX_NAME_LENGTH, "name is not too long for tox");

    for (int i = 0; i < 50; i++)
    {
        CLEAR(other);
        make_random_peer_name(other, sizeof(other));

        if (strcmp(name, other) != 0)
        {
            found_other_name = true;
        }
    }

    T_ASSERT_TRUE(found_other_name, "the names are random");

    // HINT: a tiny buffer gets a cut name, and no overflow
    char tiny[4];
    memset(tiny, 'x', sizeof(tiny));
    make_random_peer_name(tiny, 3);
    T_ASSERT_INT_EQ(strlen(tiny), 2, "cut to 2 characters and a NULL terminator");
    T_ASSERT_INT_EQ(tiny[3], 'x', "nothing written behind the buffer");

    // HINT: the longest possible name must fit into the buffer
    size_t longest_first = 0;
    size_t longest_last = 0;

    for (int i = 0; i < num_entries_name0_list; i++)
    {
        if (strlen(name0_list[i]) > longest_first)
        {
            longest_first = strlen(name0_list[i]);
        }
    }

    for (int i = 0; i < num_entries_name1_list; i++)
    {
        if (strlen(name1_list[i]) > longest_last)
        {
            longest_last = strlen(name1_list[i]);
        }
    }

    T_ASSERT_TRUE((longest_first + 1 + longest_last) < RANDOM_PEER_NAME_SIZE, "RANDOM_PEER_NAME_SIZE is big enough");
    return true;
}

/*
 * Copy the name of the proxy in the test group into "name".
 */
static void own_group_name(char *name, size_t size)
{
    uint8_t buf[TOX_MAX_NAME_LENGTH + 1];
    CLEAR(buf);
    tox_group_self_get_name(t_tox, t_group, buf, NULL);
    snprintf(name, size, "%s", (const char *)buf);
}

static bool test_default_group_name_is_replaced(void)
{
    // HINT: "ToxProxy" is the default name, it would show everybody in the group that a proxy is used
    T_ASSERT_TRUE(start_with_group(my_owm_name), "test environment");
    char name[TOX_MAX_NAME_LENGTH + 1];

    all_groups_peer_name(t_tox);
    own_group_name(name, sizeof(name));
    T_ASSERT_TRUE(strcmp(name, my_owm_name) != 0, "default name was replaced");
    T_ASSERT_PTR_NOT_NULL(strchr(name, ' '), "new name looks like a random name");

    // HINT: the new name is kept at the next start
    char name_again[TOX_MAX_NAME_LENGTH + 1];
    all_groups_peer_name(t_tox);
    own_group_name(name_again, sizeof(name_again));
    T_ASSERT_STR_EQ(name_again, name, "a random name is not replaced again");

    t_env_stop();
    return true;
}

static bool test_other_group_name_is_kept(void)
{
    // HINT: same length as "ToxProxy", but another name
    T_ASSERT_TRUE(start_with_group("ToxProxx"), "test environment");
    char name[TOX_MAX_NAME_LENGTH + 1];
    all_groups_peer_name(t_tox);
    own_group_name(name, sizeof(name));
    T_ASSERT_STR_EQ(name, "ToxProxx", "another name is kept");
    t_env_stop();

    T_ASSERT_TRUE(t_env_start(), "test environment without groups");
    // HINT: no groups at all: must not crash
    all_groups_peer_name(t_tox);
    add_all_groups_to_db(t_tox);
    T_ASSERT_INT_EQ(t_count_groups(), 0, "no groups");
    t_env_stop();
    return true;
}

static bool test_groups_are_put_into_db(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    add_all_groups_to_db(t_tox);
    T_ASSERT_INT_EQ(t_count_groups(), 1, "group is in the database");
    // HINT: at the next start the same group is not added twice
    add_all_groups_to_db(t_tox);
    T_ASSERT_INT_EQ(t_count_groups(), 1, "still 1 group");
    t_env_stop();
    return true;
}

static bool test_group_invite(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    uint8_t invite[60];
    memset(invite, 0x5a, sizeof(invite));

    // HINT: these bytes are no real invite, so no group is joined. nothing may crash
    group_invite_cb(t_tox, 0, invite, sizeof(invite), (const uint8_t *)"name", 4, NULL);
    group_invite_cb(t_tox, 0, invite, 0, (const uint8_t *)"name", 4, NULL);
    group_invite_cb(t_tox, 4711, invite, sizeof(invite), NULL, 0, NULL);
    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "no group was joined");
    T_ASSERT_INT_EQ(t_count_groups(), 0, "no group was added to the database");
    T_ASSERT_TRUE(t_log_contains("tox_group_invite_accept failed"), "failure is in the log");

    t_env_stop();
    return true;
}

static bool test_group_invite_only_from_master(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend 1 added");
    uint8_t invite[60];
    memset(invite, 0x5a, sizeof(invite));

    // HINT: friend 1 is a friend of the master, but not the master. his invite is refused
    //       before tox even looks at it, so there is no "accept failed" in the log
    group_invite_cb(t_tox, 1, invite, sizeof(invite), (const uint8_t *)"name", 4, NULL);
    T_ASSERT_TRUE(t_log_contains("received group invite from somebody who's not master!:fnum=1"), "refused invite is in the log");
    T_ASSERT_FALSE(t_log_contains("tox_group_invite_accept failed"), "the invite of friend 1 was not given to tox");

    // HINT: the invite of the master is given to tox (and fails there, because these bytes are no real invite)
    group_invite_cb(t_tox, 0, invite, sizeof(invite), (const uint8_t *)"name", 4, NULL);
    T_ASSERT_TRUE(t_log_contains("tox_group_invite_accept failed"), "the invite of the master was given to tox");

    T_ASSERT_INT_EQ(tox_group_get_number_groups(t_tox), 1, "no group was joined");
    T_ASSERT_INT_EQ(t_count_groups(), 0, "no group was added to the database");

    t_env_stop();
    return true;
}

static bool test_group_events(void)
{
    T_ASSERT_TRUE(start_with_group("Some Name"), "test environment");
    unlink(savedata_filename);

    // HINT: these callbacks save the tox data and tell the middleware (mid_roster). nothing may crash
    group_self_join_cb(t_tox, t_group, NULL);
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata is written when the proxy joins a group");
    group_self_join_cb(t_tox, 777, NULL);
    group_peer_join_cb(t_tox, t_group, t_self_peer, NULL);

    const Tox_Group_Exit_Type exit_types[] =
    {
        TOX_GROUP_EXIT_TYPE_QUIT,
        TOX_GROUP_EXIT_TYPE_TIMEOUT,
        TOX_GROUP_EXIT_TYPE_DISCONNECTED,
        TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED,
        TOX_GROUP_EXIT_TYPE_KICK,
        TOX_GROUP_EXIT_TYPE_SYNC_ERROR,
    };

    for (size_t i = 0; i < (sizeof(exit_types) / sizeof(exit_types[0])); i++)
    {
        group_peer_exit_cb(t_tox, t_group, 12345, exit_types[i], (const uint8_t *)"n", 1, (const uint8_t *)"bye", 3, NULL);
    }

    uint8_t packet[10];
    memset(packet, 1, sizeof(packet));
    group_custom_packet_cb(t_tox, t_group, t_self_peer, packet, sizeof(packet), NULL);
    group_custom_packet_cb(t_tox, t_group, t_self_peer, packet, 0, NULL);
    group_moderation_cb(t_tox, t_group, t_self_peer, 12345, TOX_GROUP_MOD_EVENT_KICK, NULL);
    group_join_fail_cb(t_tox, 777, TOX_GROUP_JOIN_FAIL_PEER_LIMIT, NULL);
    T_ASSERT_TRUE(t_log_contains("Joining group 777 failed"), "failed join is in the log");

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("groups");
    RUN_TEST(test_group_message_is_saved);
    RUN_TEST(test_group_message_id_format);
    RUN_TEST(test_group_message_sizes);
    RUN_TEST(test_group_message_unknown_sender);
    RUN_TEST(test_group_message_asks_for_push);
    RUN_TEST(test_no_push_without_group_messages);
    RUN_TEST(test_random_peer_name);
    RUN_TEST(test_default_group_name_is_replaced);
    RUN_TEST(test_other_group_name_is_kept);
    RUN_TEST(test_groups_are_put_into_db);
    RUN_TEST(test_group_invite);
    RUN_TEST(test_group_invite_only_from_master);
    RUN_TEST(test_group_events);
    SUITE_END();
    return test_summary("groups");
}
