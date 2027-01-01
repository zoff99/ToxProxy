/*
 * test_messages.c
 *
 * Tests for the main job of the proxy: messages of the friends of the master
 * are saved while the master is offline, and are sent to the master later.
 * The messages come from other people, so wrong sizes must never crash the proxy.
 */
#include "toxproxy_test.h"

#define PK_FRIEND_HEX "2222222222222222222222222222222222222222222222222222222222222222"

/*
 * Read one text column of the newest row in the Message table into "out".
 */
static void newest_message(char *pubkey, char *datahex, int *mtype, int *wrapped_len, size_t size)
{
    pubkey[0] = '\0';
    datahex[0] = '\0';
    *mtype = -1;
    *wrapped_len = -1;
    Message *p = orma_selectFromMessage(o->db);
    MessageList *pl = p->orderByidDesc(p)->toList(p);

    if ((pl != NULL) && (pl->items > 0))
    {
        snprintf(pubkey, size, "%s", (const char *)pl->l[0]->pubkey->s);
        snprintf(datahex, size, "%s", (const char *)pl->l[0]->datahex->s);
        *mtype = (int)pl->l[0]->mtype;
        *wrapped_len = (int)pl->l[0]->wrappeddatahex->l;
    }

    orma_free_MessageList(pl);
}

static bool start_with_master_and_friend(void)
{
    if (!t_env_start())
    {
        return false;
    }

    t_add_master();
    return (t_add_friend(0x22) == 1);
}

static bool test_friend_message_is_saved(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("hello master", &raw_len, msgid);
    T_ASSERT_PTR_NOT_NULL(raw, "raw message");

    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "message is saved");

    char pubkey[5000];
    char datahex[5000];
    int mtype = 0;
    int wrapped_len = 0;
    newest_message(pubkey, datahex, &mtype, &wrapped_len, sizeof(pubkey));
    T_ASSERT_STR_EQ(pubkey, PK_FRIEND_HEX, "sender is saved");
    T_ASSERT_INT_EQ(mtype, TOX_FILE_KIND_MESSAGEV2_SEND, "type is a normal message");
    T_ASSERT_INT_EQ(strlen(datahex), raw_len * 2, "the whole raw message is saved as hex");
    // HINT: "hello master" as hex is at the end of the raw message
    T_ASSERT_STR_EQ(datahex + strlen(datahex) - 24, "68656C6C6F206D6173746572", "text of the message");
    T_ASSERT_INT_EQ(wrapped_len, (int)tox_messagev2_size(raw_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0) * 2,
                    "the wrapped message for the master is saved as hex");

    // HINT: the master is offline, so his app must be woken up. but there is no push token yet
    T_ASSERT_INT_EQ(need_send_notification, 0, "no push without a token");

    free(raw);
    t_env_stop();
    return true;
}

static bool test_friend_message_asks_for_push(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    add_token("https://push.example/abc");
    read_token_from_db();

    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("wake up", &raw_len, msgid);

    // HINT: no push while the master is online
    masterIsOnline = true;
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(need_send_notification, 0, "master is online: no push");

    masterIsOnline = false;
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(need_send_notification, 1, "master is offline: push is wanted");
    T_ASSERT_INT_EQ(t_count_messages(), 2, "both messages are saved");

    free(raw);
    t_env_stop();
    return true;
}

static bool test_friend_message_wrong_sizes(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint8_t small[TOX_PUBLIC_KEY_SIZE + 4 + 2];
    memset(small, 1, sizeof(small));

    // HINT: a real message has at least the id (32 bytes), a timestamp (4 + 2 bytes) and 1 byte of text
    friend_message_v2_cb(t_tox, 1, NULL, 100);
    friend_message_v2_cb(t_tox, 1, small, 0);
    friend_message_v2_cb(t_tox, 1, small, 1);
    friend_message_v2_cb(t_tox, 1, small, TOX_PUBLIC_KEY_SIZE - 1);
    friend_message_v2_cb(t_tox, 1, small, sizeof(small) - 1);
    T_ASSERT_INT_EQ(t_count_messages(), 0, "too short messages are ignored");

    const size_t big_size = TOX_MAX_FILETRANSFER_SIZE_MSGV2 + 1;
    uint8_t *big = calloc(1, big_size);
    T_ASSERT_PTR_NOT_NULL(big, "memory");
    memset(big, 'b', big_size);
    friend_message_v2_cb(t_tox, 1, big, big_size);
    T_ASSERT_INT_EQ(t_count_messages(), 0, "a too long message is ignored");

    // HINT: the longest message that is allowed is saved
    friend_message_v2_cb(t_tox, 1, big, big_size - 1);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "longest message is saved");
    free(big);

    // HINT: a friend number that does not exist
    friend_message_v2_cb(t_tox, 4711, small, sizeof(small));
    T_ASSERT_INT_EQ(t_count_messages(), 1, "unknown friend is ignored");

    t_env_stop();
    return true;
}

static bool test_master_command_add_friend(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];

    // HINT: the command is "fp:" + 64 hex digits + 1 more character
    uint8_t *raw = t_make_raw_message("fp:3333333333333333333333333333333333333333333333333333333333333333X",
                                      &raw_len, msgid);
    friend_message_v2_cb(t_tox, 0, raw, raw_len);
    free(raw);
    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "friend added in tox");
    T_ASSERT_INT_EQ(t_count_friends(), 3, "friend added in the database");
    T_ASSERT_INT_EQ(t_count_messages(), 0, "a command of the master is not saved as message");

    // HINT: a key that is not hex adds nobody
    raw = t_make_raw_message("fp:33333333333333333333333333333333333333333333333333333333333333zzX", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 0, raw, raw_len);
    free(raw);
    // HINT: wrong length
    raw = t_make_raw_message("fp:4444", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 0, raw, raw_len);
    free(raw);
    // HINT: any other text from the master is ignored
    raw = t_make_raw_message("how are you, proxy?", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 0, raw, raw_len);
    free(raw);
    // HINT: almost the kill switch command
    raw = t_make_raw_message("DELETE_EVERYTHING!", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 0, raw, raw_len);
    free(raw);

    T_ASSERT_INT_EQ(tox_self_get_friend_list_size(t_tox), 3, "nobody else was added");
    T_ASSERT_INT_EQ(t_count_messages(), 0, "nothing was saved");

    t_env_stop();
    return true;
}

static const char *kill_command_sender_text = "";
static uint32_t kill_command_sender_friend = 0;

static void send_text_as_friend(void)
{
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message(kill_command_sender_text, &raw_len, msgid);
    friend_message_v2_cb(t_tox, kill_command_sender_friend, raw, raw_len);
    free(raw);
}

static bool test_master_command_delete_everything(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    kill_command_sender_text = "DELETE_EVERYTHING";

    // HINT: from a normal friend this is just a text message
    kill_command_sender_friend = 1;
    T_ASSERT_INT_EQ(t_exit_code_of(send_text_as_friend), 99, "a friend can not stop the proxy");
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata is still there");

    kill_command_sender_friend = 0;
    T_ASSERT_INT_EQ(t_exit_code_of(send_text_as_friend), 0, "the master stops the proxy");
    T_ASSERT_FALSE(file_exists(savedata_filename), "savedata was deleted");

    t_env_stop();
    return true;
}

static bool test_edited_message(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("edited text", &raw_len, msgid);

    friend_correct_message_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "edit is saved");

    char pubkey[5000];
    char datahex[5000];
    int mtype = 0;
    int wrapped_len = 0;
    newest_message(pubkey, datahex, &mtype, &wrapped_len, sizeof(pubkey));
    T_ASSERT_INT_EQ(mtype, TOX_FILE_KIND_MESSAGEV2_ALTER, "type is an edit");
    T_ASSERT_STR_EQ(pubkey, PK_FRIEND_HEX, "sender is saved");

    // HINT: the friend sends the edit again when he did not get the receipt. it is saved only once
    friend_correct_message_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the same edit is not saved twice");

    // HINT: these are ignored
    friend_correct_message_v2_cb(t_tox, 0, raw, raw_len);
    friend_correct_message_v2_cb(t_tox, 1, raw, TOX_PUBLIC_KEY_SIZE - 1);
    friend_correct_message_v2_cb(t_tox, 1, NULL, raw_len);
    friend_correct_message_v2_cb(t_tox, 1, raw, TOX_MAX_FILETRANSFER_SIZE_MSGV2 + 1);
    friend_correct_message_v2_cb(t_tox, 4711, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "edits from the master, wrong sizes and unknown friends are ignored");

    free(raw);
    t_env_stop();
    return true;
}

// a reaction (thumbs up) to an older message, with the id 0x55, 0x55, ...
static uint8_t *make_raw_reaction(uint32_t *raw_len)
{
    const uint8_t emoji[4] = {0xf0, 0x9f, 0x91, 0x8d};
    uint8_t alter_id[TOX_PUBLIC_KEY_SIZE];
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    memset(alter_id, 0x55, sizeof(alter_id));

    *raw_len = tox_messagev2_size(1 + sizeof(emoji), TOX_FILE_KIND_MESSAGEV2_ALTER, TOX_MESSAGEV2_ALTER_TYPE_REACTION);
    uint8_t *raw = calloc(1, *raw_len);

    if ((raw != NULL) && (!tox_messagev2_reaction_wrap(TOX_MESSAGEV2_REACTION_ACTION_SET, emoji, sizeof(emoji), alter_id,
                          1700000001, 1, raw, msgid)))
    {
        free(raw);
        return NULL;
    }

    return raw;
}

static bool test_reaction(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint32_t raw_len = 0;
    uint8_t *raw = make_raw_reaction(&raw_len);
    T_ASSERT_PTR_NOT_NULL(raw, "raw reaction");

    friend_reaction_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "reaction is saved");

    char pubkey[5000];
    char datahex[5000];
    int mtype = 0;
    int wrapped_len = 0;
    newest_message(pubkey, datahex, &mtype, &wrapped_len, sizeof(pubkey));
    T_ASSERT_INT_EQ(mtype, TOX_FILE_KIND_MESSAGEV2_ALTER, "type is the same as for an edit");
    T_ASSERT_STR_EQ(pubkey, PK_FRIEND_HEX, "sender is saved");

    // HINT: every byte must arrive at the app of the master without a change
    uint8_t saved[200];
    T_ASSERT_INT_EQ((int)strlen(datahex), (int)raw_len * 2, "length of the saved bytes");
    T_ASSERT_TRUE(hex_to_bin(datahex, strlen(datahex), saved, raw_len), "saved bytes");
    T_ASSERT_INT_EQ(memcmp(saved, raw, raw_len), 0, "the bytes are not changed");

    friend_reaction_v2_cb(t_tox, 1, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the same reaction is not saved twice");

    // HINT: these are ignored
    friend_reaction_v2_cb(t_tox, 0, raw, raw_len);
    friend_reaction_v2_cb(t_tox, 1, raw, TOX_PUBLIC_KEY_SIZE - 1);
    friend_reaction_v2_cb(t_tox, 1, NULL, raw_len);
    friend_reaction_v2_cb(t_tox, 1, raw, TOX_MAX_FILETRANSFER_SIZE_MSGV2 + 1);
    friend_reaction_v2_cb(t_tox, 4711, raw, raw_len);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "reactions from the master, wrong sizes and unknown friends are ignored");

    free(raw);
    t_env_stop();
    return true;
}

static bool check_is_saved_reaction(int mtype, const char *datahex, bool expected)
{
    Message *m = orma_new_Message(o->db);
    m->mtype = mtype;
    m->datahex = (datahex == NULL) ? NULL : csb(datahex);
    const bool result = is_saved_reaction(m);
    orma_free_Message(m);
    return (result == expected);
}

static bool test_find_saved_reactions(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    const int alter = TOX_FILE_KIND_MESSAGEV2_ALTER;

    // HINT: 38 bytes (76 hex digits) come before the alter type
    char datahex[200];
    memset(datahex, 'A', sizeof(datahex));
    datahex[sizeof(datahex) - 1] = 0;
    memcpy(datahex + 76, "02", 2);
    T_ASSERT_TRUE(check_is_saved_reaction(alter, datahex, true), "a reaction");
    T_ASSERT_TRUE(check_is_saved_reaction(TOX_FILE_KIND_MESSAGEV2_SEND, datahex, false), "a normal message");
    memcpy(datahex + 76, "01", 2);
    T_ASSERT_TRUE(check_is_saved_reaction(alter, datahex, false), "an edit");
    memcpy(datahex + 76, "XX", 2);
    T_ASSERT_TRUE(check_is_saved_reaction(alter, datahex, false), "broken data");
    memcpy(datahex + 76, "02", 2);
    datahex[78] = 0;
    T_ASSERT_TRUE(check_is_saved_reaction(alter, datahex, true), "it ends after the alter type");
    datahex[77] = 0;
    T_ASSERT_TRUE(check_is_saved_reaction(alter, datahex, false), "half of the alter type is missing");
    T_ASSERT_TRUE(check_is_saved_reaction(alter, "", false), "no data");
    T_ASSERT_TRUE(check_is_saved_reaction(alter, NULL, false), "NULL");

    t_env_stop();
    return true;
}

// HINT: tox is not connected in the tests, so the app of the master has no capabilities here, like a very old app
static bool test_reaction_waits_for_new_app(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    masterIsOnline = true;
    uint32_t raw_len = 0;
    uint8_t *raw = make_raw_reaction(&raw_len);
    friend_reaction_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);

    // HINT: the data for the master is broken on purpose. so there is a warning in the log when ToxProxy wants to send it
    const char *warning = "saved message is not valid hex, it is not sent";
    const char *break_data = "UPDATE Message SET wrappeddatahex = 'XXXX';";
    run_sql("break the saved data", break_data);
    send_sync_msgs(t_tox);
    T_ASSERT_FALSE(t_log_contains(warning), "the reaction is not sent to an old app");
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the reaction stays saved");

    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    raw = t_make_raw_message("hello master", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);

    run_sql("break the saved data", break_data);
    send_sync_msgs(t_tox);
    T_ASSERT_TRUE(t_log_contains(warning), "a normal message does not have to wait");

    masterIsOnline = false;
    t_env_stop();
    return true;
}

// HINT: see test_reaction_waits_for_new_app()
static bool test_edit_waits_for_new_app(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    masterIsOnline = true;
    const uint8_t alter_id[TOX_PUBLIC_KEY_SIZE] = {0x55};
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t raw[200];
    const uint32_t raw_len = tox_messagev2_size(4, TOX_FILE_KIND_MESSAGEV2_ALTER, TOX_MESSAGEV2_ALTER_TYPE_CORRECT);
    T_ASSERT_TRUE(tox_messagev2_correct_wrap(4, (const uint8_t *)"text", alter_id, 1700000001, 1, raw, msgid), "raw edit");
    friend_correct_message_v2_cb(t_tox, 1, raw, raw_len);

    run_sql("break the saved data", "UPDATE Message SET wrappeddatahex = 'XXXX';");
    send_sync_msgs(t_tox);
    T_ASSERT_FALSE(t_log_contains("saved message is not valid hex, it is not sent"), "the edit is not sent to an old app");
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the edit stays saved");

    masterIsOnline = false;
    t_env_stop();
    return true;
}

static bool test_receipt_of_friend_is_saved(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    memset(msgid, 0x77, sizeof(msgid));

    // HINT: a friend confirms a message of the master. the master is offline, so the receipt is saved for him
    friend_read_receipt_message_v2_cb(t_tox, 1, 1700000001, msgid);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "receipt is saved");

    char pubkey[5000];
    char datahex[5000];
    int mtype = 0;
    int wrapped_len = 0;
    newest_message(pubkey, datahex, &mtype, &wrapped_len, sizeof(pubkey));
    T_ASSERT_INT_EQ(mtype, TOX_FILE_KIND_MESSAGEV2_ANSWER, "type is a receipt");
    T_ASSERT_STR_EQ(pubkey, PK_FRIEND_HEX, "sender is saved");
    T_ASSERT_INT_EQ(msgid[0], 0x77, "the id of the caller is not changed");

    // HINT: these must not crash
    friend_read_receipt_message_v2_cb(t_tox, 1, 1700000001, NULL);
    friend_read_receipt_message_v2_cb(t_tox, 4711, 1700000001, msgid);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "nothing more is saved");

    t_env_stop();
    return true;
}

static bool test_receipt_of_master_deletes_message(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("first", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);
    raw = t_make_raw_message("second", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);
    T_ASSERT_INT_EQ(t_count_messages(), 2, "2 messages are waiting for the master");

    // HINT: the master confirms the first message with the id of the wrapped (sync) message
    uint8_t sync_id[TOX_PUBLIC_KEY_SIZE];
    CLEAR(sync_id);
    Message *p = orma_selectFromMessage(o->db);
    MessageList *pl = p->orderByidAsc(p)->toList(p);
    T_ASSERT_PTR_NOT_NULL(pl, "list of messages");
    T_ASSERT_TRUE(hex_to_bin((const char *)pl->l[0]->message_sync_hashid->s, pl->l[0]->message_sync_hashid->l,
                             sync_id, sizeof(sync_id)), "id of the wrapped message");
    orma_free_MessageList(pl);

    friend_read_receipt_message_v2_cb(t_tox, 0, 1700000002, sync_id);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the confirmed message is deleted, the other one stays");

    // HINT: the same receipt again finds nothing to delete. then it is saved like a receipt of a friend
    friend_read_receipt_message_v2_cb(t_tox, 0, 1700000003, sync_id);
    T_ASSERT_INT_EQ(t_count_messages(), 2, "unknown receipt is saved");

    t_env_stop();
    return true;
}

static bool test_old_message_format(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");

    // HINT: a msgV3 message ends with 2 zero bytes (the guard), the message id and a timestamp
    uint8_t v3[1 + TOX_MSGV3_GUARD + TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH];
    memset(v3, 0, sizeof(v3));
    v3[0] = 'a';
    friend_message_cb(t_tox, 1, TOX_MESSAGE_TYPE_NORMAL, v3, sizeof(v3), NULL);

    // HINT: without the guard it is a plain old message
    memset(v3, 'b', sizeof(v3));
    friend_message_cb(t_tox, 1, TOX_MESSAGE_TYPE_NORMAL, v3, sizeof(v3), NULL);
    friend_message_cb(t_tox, 1, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"plain", 5, NULL);
    friend_message_cb(t_tox, 1, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"", 0, NULL);
    friend_message_cb(t_tox, 1, TOX_MESSAGE_TYPE_NORMAL, NULL, 100, NULL);

    // HINT: old messages are not supported and never saved
    T_ASSERT_INT_EQ(t_count_messages(), 0, "old messages are not saved");
    T_ASSERT_TRUE(t_log_contains("YOU are using the old Message format"), "warning is in the log");

    friend_sync_message_v2_cb(t_tox, 1, v3, sizeof(v3));

    t_env_stop();
    return true;
}

static bool test_send_saved_messages_to_master(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    add_token("https://push.example/abc");
    read_token_from_db();
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("for the master", &raw_len, msgid);
    masterIsOnline = true;
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    friend_correct_message_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);
    T_ASSERT_INT_EQ(need_send_notification, 0, "no push while the master is online");

    // HINT: tox is not connected in the tests, so nothing is really sent. but nothing may crash or get lost
    send_sync_msgs(t_tox);
    T_ASSERT_INT_EQ(t_count_messages(), 1, "messages stay saved until the master confirms them");

    // HINT: when the master is offline, his app is woken up instead
    masterIsOnline = false;
    send_sync_msgs(t_tox);
    T_ASSERT_INT_EQ(need_send_notification, 1, "push is wanted");

    t_env_stop();
    return true;
}

static bool test_send_damaged_messages(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    const char *damaged[] = {"", "A", "ABC", "zz", "12345g", "  "};

    // HINT: rows of a damaged database. they must be skipped without a crash
    for (size_t i = 0; i < (sizeof(damaged) / sizeof(damaged[0])); i++)
    {
        Message *m = orma_new_Message(o->db);
        m->pubkey = csb("zz");
        m->datahex = csb("zz");
        m->wrappeddatahex = csb(damaged[i]);
        m->message_hashid = csb("q");
        m->message_sync_hashid = csb("q");
        orma_insertIntoMessage(m);
        orma_free_Message(m);

        Group_message *gm = orma_new_Group_message(o->db);
        gm->groupid = csb("zz");
        gm->peerpubkey = csb("zz");
        gm->datahex = csb("zz");
        gm->wrappeddatahex = csb(damaged[i]);
        gm->message_hashid = csb("q");
        gm->message_sync_hashid = csb("q");
        orma_insertIntoGroup_message(gm);
        orma_free_Group_message(gm);
    }

    masterIsOnline = true;
    send_sync_msgs(t_tox);
    send_sync_msg_to_master(t_tox, NULL, "test");
    T_ASSERT_TRUE(t_log_contains("saved message is not valid hex, it is not sent"), "damaged rows are in the log");
    T_ASSERT_INT_EQ(t_count_messages(), 6, "rows are still there");

    t_env_stop();
    return true;
}

static bool test_conferences(void)
{
    T_ASSERT_TRUE(start_with_master_and_friend(), "test environment");
    uint8_t cookie[50];
    memset(cookie, 0x5a, sizeof(cookie));

    // HINT: conferences are the old kind of group chat. invites are only taken from the master,
    //       and this cookie is no real invite. nothing may crash
    conference_invite_cb(t_tox, 1, TOX_CONFERENCE_TYPE_TEXT, cookie, sizeof(cookie), NULL);
    conference_invite_cb(t_tox, 0, TOX_CONFERENCE_TYPE_TEXT, cookie, sizeof(cookie), NULL);
    conference_invite_cb(t_tox, 0, TOX_CONFERENCE_TYPE_TEXT, cookie, 0, NULL);
    T_ASSERT_INT_EQ(tox_conference_get_chatlist_size(t_tox), 0, "no conference joined");

    conference_message_cb(t_tox, 0, 0, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"x", 1, NULL);
    conference_peer_list_changed_cb(t_tox, 0, NULL);

    // HINT: a real conference, with the proxy itself as peer 0
    const uint32_t conference = tox_conference_new(t_tox, NULL);
    T_ASSERT_INT_EQ(conference, 0, "conference created");
    conference_message_cb(t_tox, conference, 0, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"x", 1, NULL);
    conference_message_cb(t_tox, conference, 77, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"x", 1, NULL);
    T_ASSERT_INT_EQ(t_count_messages(), 0, "conference messages are not saved");

    uint8_t *name = get_friend_name(t_tox, 1);
    T_ASSERT_PTR_NULL(name, "a friend that was never online has no name");
    T_ASSERT_PTR_NULL(get_friend_name(t_tox, 4711), "unknown friend has no name");

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("messages");
    RUN_TEST(test_friend_message_is_saved);
    RUN_TEST(test_friend_message_asks_for_push);
    RUN_TEST(test_friend_message_wrong_sizes);
    RUN_TEST(test_master_command_add_friend);
    RUN_TEST(test_master_command_delete_everything);
    RUN_TEST(test_edited_message);
    RUN_TEST(test_reaction);
    RUN_TEST(test_find_saved_reactions);
    RUN_TEST(test_reaction_waits_for_new_app);
    RUN_TEST(test_edit_waits_for_new_app);
    RUN_TEST(test_receipt_of_friend_is_saved);
    RUN_TEST(test_receipt_of_master_deletes_message);
    RUN_TEST(test_old_message_format);
    RUN_TEST(test_send_saved_messages_to_master);
    RUN_TEST(test_send_damaged_messages);
    RUN_TEST(test_conferences);
    SUITE_END();
    return test_summary("messages");
}
