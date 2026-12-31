/*
 * toxproxy_test.h — common code for all ToxProxy unit tests
 *
 * ToxProxy is one C file with a main() function. A test includes that file, so
 * it can call every function directly (also the "static" ones). The main() of
 * ToxProxy is renamed to toxproxy_main(), because the test has its own main().
 *
 * Every test starts its own test environment with t_env_start():
 *   - a new empty temporary directory (ToxProxy writes its files there)
 *   - a new database
 *   - a new Tox, that never connects to the network
 * so the tests do not depend on each other and can run in any order.
 */
#ifndef TOXPROXY_TEST_H
#define TOXPROXY_TEST_H

#define main toxproxy_main
#include "../src/ToxProxy.c"
#undef main

#include <sys/socket.h>
#include <sys/wait.h>

#include "test_framework.h"

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/lsan_interface.h>
#endif

// HINT: a public key is this many hex characters
#define T_PK_HEX_LEN (TOX_PUBLIC_KEY_SIZE * 2)

static Tox *t_tox = NULL;
static bool t_env_is_active = false;
static char t_env_dir[200];
static char t_start_dir[2000];

/*
 * Stop the test environment: free everything and delete the temporary directory.
 */
static void t_env_stop(void)
{
    if (!t_env_is_active)
    {
        return;
    }

    tox_utils_kill(t_tox);
    t_tox = NULL;
    mid_free(g_mid_state);
    g_mid_state = NULL;
    shutdown_db();
    o = NULL;
    close_logfile();
    free(NOTIFICATION__device_token);
    NOTIFICATION__device_token = NULL;

    if (chdir(t_start_dir) != 0)
    {
        printf("could not leave the test directory\n");
    }

    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", t_env_dir);
    run_shell_cmd(cmd);
    t_env_is_active = false;
}

/*
 * Start a fresh test environment. A test that has failed did not stop its
 * environment, so that is done here first.
 *
 * return: true if everything is ready
 */
static bool t_env_start(void)
{
    t_env_stop();

    if (getcwd(t_start_dir, sizeof(t_start_dir)) == NULL)
    {
        return false;
    }

    snprintf(t_env_dir, sizeof(t_env_dir), "/tmp/toxproxy_test_XXXXXX");
    if ((mkdtemp(t_env_dir) == NULL) || (chdir(t_env_dir) != 0))
    {
        return false;
    }

    // HINT: put all global values of ToxProxy back to their start values
    masterIsOnline = false;
    use_tor = 0;
    g_sync_state = SYNC_IDLE;
    g_last_received_time = 0;
    my_connection_status = TOX_CONNECTION_NONE;
    my_last_online_ts = 0;
    need_send_notification = 0;
    notification_thread_stop = 1;
    tox_loop_running = 1;
    fake_curl_reset();

    mkdir(save_dir, S_IRWXU);
    openLogFile();
    create_db();
    g_mid_state = mid_new(NULL, NULL, 0);

    if (sodium_init() == -1)
    {
        return false;
    }

    // HINT: no IPv6 and no LAN discovery, so the tests also work on computers without IPv6 and send nothing
    struct Tox_Options options;
    tox_options_default(&options);
    options.ipv6_enabled = false;
    options.local_discovery_enabled = false;
    options.log_callback = tox_log_cb__custom;
    t_tox = tox_utils_new(&options, NULL);

    if (t_tox == NULL)
    {
        return false;
    }

    char own_toxid[(TOX_ADDRESS_SIZE * 2) + 1];
    CLEAR(own_toxid);
    save_own_toxid(t_tox, own_toxid, sizeof(own_toxid));

    t_env_is_active = true;
    return true;
}

// ---------------------------------------------------------------------------
// counting rows in the database
// ---------------------------------------------------------------------------

static int t_count_messages(void)
{
    Message *m = orma_selectFromMessage(o->db);
    return (int)m->count(m);
}

static int t_count_group_messages(void)
{
    Group_message *gm = orma_selectFromGroup_message(o->db);
    return (int)gm->count(gm);
}

static int t_count_friends(void)
{
    Friend *f = orma_selectFromFriend(o->db);
    return (int)f->count(f);
}

static int t_count_groups(void)
{
    Group *g = orma_selectFromGroup(o->db);
    return (int)g->count(g);
}

// ---------------------------------------------------------------------------
// master and friends
// ---------------------------------------------------------------------------

/*
 * Fill a public key with one byte value. So the key 0x22 is "2222...22" as hex.
 */
static void t_make_pk(uint8_t *public_key, uint8_t value)
{
    memset(public_key, value, TOX_PUBLIC_KEY_SIZE);
}

/*
 * The first friend request makes the sender the master of the proxy. The master is friend number 0.
 */
static void t_add_master(void)
{
    uint8_t pk_master[TOX_PUBLIC_KEY_SIZE];
    t_make_pk(pk_master, 0x11);
    friend_request_cb(t_tox, pk_master, (const uint8_t *)"hi", 2, NULL);
}

/*
 * The master tells the proxy to add one of his friends.
 *
 * return: the friend number of the new friend, or UINT32_MAX
 */
static uint32_t t_add_friend(uint8_t pk_value)
{
    uint8_t packet[TOX_PUBLIC_KEY_SIZE + 1];
    packet[0] = CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY;
    t_make_pk(packet + 1, pk_value);
    friend_lossless_packet_cb(t_tox, 0, packet, sizeof(packet), NULL);
    return tox_friend_by_public_key(t_tox, packet + 1, NULL);
}

/*
 * Build a msgV2 message with the given text, like a friend would send it.
 *
 * return: a new buffer with the raw message (the caller has to free it)
 */
static uint8_t *t_make_raw_message(const char *text, uint32_t *raw_len, uint8_t *msgid)
{
    const uint32_t text_len = (uint32_t)strlen(text);
    *raw_len = tox_messagev2_size(text_len, TOX_FILE_KIND_MESSAGEV2_SEND, 0);
    uint8_t *raw = calloc(1, *raw_len);

    if (raw != NULL)
    {
        tox_messagev2_wrap(text_len, TOX_FILE_KIND_MESSAGEV2_SEND, 0, (const uint8_t *)text, 1700000000, 0, raw, msgid);
    }

    return raw;
}

// ---------------------------------------------------------------------------
// other helpers
// ---------------------------------------------------------------------------

/*
 * return: true if the logfile of ToxProxy contains the text
 */
static bool t_log_contains(const char *text)
{
    size_t size = 0;
    char *log_text = (char *)read_whole_file(log_filename, &size);

    if (log_text == NULL)
    {
        return false;
    }

    const bool found = (strstr(log_text, text) != NULL);
    free(log_text);
    return found;
}

/*
 * Some functions of ToxProxy stop the whole program with exit(). Such a
 * function is called in a child process, so that the test itself goes on.
 *
 * return: the exit code of the function, or -1 if it has crashed or did not call exit()
 */
static int t_exit_code_of(void (*function)(void))
{
    fflush(stdout);
    const pid_t pid = fork();

    if (pid < 0)
    {
        return -1;
    }

    if (pid == 0)
    {
#if defined(__SANITIZE_ADDRESS__)
        // HINT: the child stops in the middle of a test, and never frees the test environment.
        //       so the leak check is done now (nothing is lost yet), and that turns off the check at exit
        __lsan_do_leak_check();
#endif
        // HINT: the output of the child is not interesting. to see it when a test fails, run the test with
        //       T_CHILD_OUTPUT=/tmp/child.txt ./_bin/test_xyz
        const char *child_output = getenv("T_CHILD_OUTPUT");

        if (child_output == NULL)
        {
            child_output = "/dev/null";
        }

        if ((freopen(child_output, "a", stdout) == NULL) || (freopen(child_output, "a", stderr) == NULL))
        {
            _exit(98);
        }

        function();
        // HINT: 99 means: the function came back, and did not call exit()
        _exit(99);
    }

    int status = 0;

    if (waitpid(pid, &status, 0) != pid)
    {
        return -1;
    }

    if (!WIFEXITED(status))
    {
        return -1;
    }

    return WEXITSTATUS(status);
}

#endif /* TOXPROXY_TEST_H */
