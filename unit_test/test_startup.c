/*
 * test_startup.c
 *
 * Tests for the start of the proxy (command line, bootstrap) and for the main
 * loop. Functions that stop the whole program are run in a child process.
 */
#include "toxproxy_test.h"

static char *t_argv[4];
static int t_argc = 0;

static void set_args(const char *arg1, const char *arg2)
{
    t_argv[0] = "ToxProxy";
    t_argv[1] = (char *)arg1;
    t_argv[2] = (char *)arg2;
    t_argv[3] = NULL;
    t_argc = 1;

    if (arg1 != NULL)
    {
        t_argc = 2;
    }

    if (arg2 != NULL)
    {
        t_argc = 3;
    }

    // HINT: tell getopt to start again with the first argument
    optind = 1;
}

static void run_parse_command_line(void)
{
    parse_command_line(t_argc, t_argv);
}

static void run_toxproxy_main(void)
{
    toxproxy_main(t_argc, t_argv);
}

static bool test_command_line_options(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    set_args(NULL, NULL);
    parse_command_line(t_argc, t_argv);
    T_ASSERT_INT_EQ(use_tor, 0, "no options: no Tor");

    set_args("-T", NULL);
    parse_command_line(t_argc, t_argv);
    T_ASSERT_INT_EQ(use_tor, 1, "-T: use Tor");

    // HINT: Tor is off again when the option is not given
    set_args(NULL, NULL);
    parse_command_line(t_argc, t_argv);
    T_ASSERT_INT_EQ(use_tor, 0, "Tor is off again");

    t_env_stop();
    return true;
}

static bool test_command_line_exit_codes(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    set_args("--version", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 0, "--version");
    set_args("--help", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 0, "--help");
    // HINT: exit(-2) is seen as 254 by the shell
    set_args("--no-such-option", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 254, "unknown long option");
    set_args("-x", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 254, "unknown short option");
    set_args("-T", "--version");
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 0, "-T --version");
    set_args("-T", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_parse_command_line), 99, "-T alone does not stop the program");

    t_env_stop();
    return true;
}

static bool test_main_with_version_option(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    // HINT: the real main() of ToxProxy: it opens the log and the database, then --version stops it
    set_args("--version", NULL);
    T_ASSERT_INT_EQ(t_exit_code_of(run_toxproxy_main), 0, "main() with --version");
    T_ASSERT_TRUE(t_log_contains("ToxProxy version:"), "version is in the log");
    T_ASSERT_TRUE(t_log_contains("toxcore capabilities:"), "capabilities are in the log");
    T_ASSERT_TRUE(t_log_contains("libsodium version:"), "libsodium version is in the log");
    t_env_stop();
    return true;
}

static bool test_bootstrap_error_names(void)
{
    T_ASSERT_STR_EQ(bootstrap_error_name(TOX_ERR_BOOTSTRAP_OK), "TOX_ERR_BOOTSTRAP_OK", "ok");
    T_ASSERT_STR_EQ(bootstrap_error_name(TOX_ERR_BOOTSTRAP_NULL), "TOX_ERR_BOOTSTRAP_NULL", "null");
    T_ASSERT_STR_EQ(bootstrap_error_name(TOX_ERR_BOOTSTRAP_BAD_HOST), "TOX_ERR_BOOTSTRAP_BAD_HOST", "bad host");
    T_ASSERT_STR_EQ(bootstrap_error_name(TOX_ERR_BOOTSTRAP_BAD_PORT), "TOX_ERR_BOOTSTRAP_BAD_PORT", "bad port");
    T_ASSERT_STR_EQ(bootstrap_error_name((TOX_ERR_BOOTSTRAP)1234), "unknown error", "unknown");
    return true;
}

static bool test_bootstrap_nodes(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: only addresses of this computer, so nothing goes out to the network
    DHT_node nodes[] =
    {
        {"127.0.0.1", 33445, "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C", {0}},
        {"127.0.0.1", 33446, "this key is not hex, so this node must be skipped ..............", {0}},
        {"127.0.0.1", 33447, "10c00eb250c3233e343e2aeba07115a5c28920e9c8d29492f6d00b29049edc7e", {0}},
        {"127.0.0.1", 0, "10C00EB250C3233E343E2AEBA07115A5C28920E9C8D29492F6D00B29049EDC7E", {0}},
        {"127.0.0.1", 33448, "ABCD", {0}},
    };
    const int num_nodes = (int)(sizeof(nodes) / sizeof(DHT_node));

    bootstap_nodes(t_tox, nodes, num_nodes, 0);
    T_ASSERT_INT_EQ(nodes[0].key_bin[0], 0x7e, "uppercase key was converted");
    T_ASSERT_INT_EQ(nodes[0].key_bin[31], 0x4c, "last byte of the key");
    T_ASSERT_INT_EQ(nodes[2].key_bin[0], 0x10, "lowercase key was converted");
    T_ASSERT_INT_EQ(nodes[1].key_bin[0], 0, "a key that is not hex is not used");
    T_ASSERT_INT_EQ(nodes[4].key_bin[0], 0, "a key that is too short is not used");
    T_ASSERT_TRUE(t_log_contains("bootstrap:127.0.0.1 33446 has no valid public key"), "bad node is in the log");

    // HINT: also as TCP relays, and with strange node counts. nothing may crash
    bootstap_nodes(t_tox, nodes, num_nodes, 1);
    bootstap_nodes(t_tox, nodes, 1, 1);
    bootstap_nodes(t_tox, nodes, 0, 1);
    bootstap_nodes(t_tox, nodes, -5, 0);

    t_env_stop();
    return true;
}

static bool test_shuffle(void)
{
    int numbers[50];
    int seen[50];
    CLEAR(seen);

    for (int i = 0; i < 50; i++)
    {
        numbers[i] = i;
    }

    shuffle(numbers, 50);

    // HINT: after the shuffle every number must still be there exactly once
    for (int i = 0; i < 50; i++)
    {
        T_ASSERT_TRUE((numbers[i] >= 0) && (numbers[i] < 50), "number is in range");
        seen[numbers[i]]++;
    }

    for (int i = 0; i < 50; i++)
    {
        T_ASSERT_INT_EQ(seen[i], 1, "every number exactly once");
    }

    // HINT: these must not crash
    shuffle(numbers, 1);
    shuffle(numbers, 0);
    return true;
}

static bool test_time_functions(void)
{
    const time_t before = time(NULL);
    const uint32_t now = timestamp_now();
    T_ASSERT_TRUE((now >= (uint32_t)before) && (now <= (uint32_t)before + 2), "timestamp_now() is the current time");

    const uint64_t t1 = current_time_monotonic_app();
    usleep_usec(30 * 1000);
    const uint64_t t2 = current_time_monotonic_app();
    T_ASSERT_TRUE(t2 >= t1 + 25, "30 ms sleep takes at least 25 ms");
    T_ASSERT_TRUE(t2 < t1 + 5000, "and not many seconds");
    return true;
}

static bool test_callbacks_can_be_registered(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    register_tox_callbacks(t_tox);
    // HINT: with the callbacks set, tox must still work
    tox_iterate(t_tox, NULL);
    mid_iterate(g_mid_state, t_tox);
    print_toxid_banner("TEST-TOXID");
    t_env_stop();
    return true;
}

static void *send_sigint_later(void *arg)
{
    (void)arg;
    usleep_usec(600 * 1000);
    kill(getpid(), SIGINT);
    return NULL;
}

static bool test_main_loop_stops_on_sigint(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    t_add_master();
    T_ASSERT_INT_EQ(t_add_friend(0x22), 1, "friend added");
    uint32_t raw_len = 0;
    uint8_t msgid[TOX_PUBLIC_KEY_SIZE];
    uint8_t *raw = t_make_raw_message("waiting message", &raw_len, msgid);
    friend_message_v2_cb(t_tox, 1, raw, raw_len);
    free(raw);
    unlink(savedata_filename);

    // HINT: "online", so that the loop does not bootstrap to the real Tox network
    my_connection_status = TOX_CONNECTION_UDP;
    masterIsOnline = true;
    tox_loop_running = 1;
    signal(SIGINT, sigint_handler);

    // HINT: another signal does not stop the loop
    sigint_handler(SIGTERM);
    T_ASSERT_INT_EQ(tox_loop_running, 1, "SIGTERM is not handled");

    pthread_t stopper;
    T_ASSERT_INT_EQ(pthread_create(&stopper, NULL, send_sigint_later, NULL), 0, "helper thread");
    const uint64_t before = current_time_monotonic_app();
    run_main_loop(t_tox);
    const uint64_t loop_time = current_time_monotonic_app() - before;
    pthread_join(stopper, NULL);
    signal(SIGINT, SIG_DFL);

    T_ASSERT_INT_EQ(tox_loop_running, 0, "SIGINT has stopped the loop");
    T_ASSERT_TRUE(loop_time >= 400, "the loop ran until the signal came");
    T_ASSERT_TRUE(loop_time < 10000, "the loop stopped soon after the signal");
    T_ASSERT_TRUE(file_exists(savedata_filename), "the loop saves the tox data");
    T_ASSERT_INT_EQ(t_count_messages(), 1, "the waiting message is still saved");

    t_env_stop();
    return true;
}

static bool test_main_loop_offline_waits_before_bootstrap(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: offline since right now. the loop must wait before it bootstraps again
    my_connection_status = TOX_CONNECTION_NONE;
    my_last_online_ts = timestamp_now();
    tox_loop_running = 1;
    signal(SIGINT, sigint_handler);

    pthread_t stopper;
    T_ASSERT_INT_EQ(pthread_create(&stopper, NULL, send_sigint_later, NULL), 0, "helper thread");
    run_main_loop(t_tox);
    pthread_join(stopper, NULL);
    signal(SIGINT, SIG_DFL);

    T_ASSERT_FALSE(t_log_contains("Tox NOT online, bootstrapping again"), "no bootstrap right after going offline");

    t_env_stop();
    return true;
}

static bool test_offline_bootstrap_timing(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: the proxy goes offline right now
    self_connection_status_cb(t_tox, TOX_CONNECTION_NONE, NULL);
    const uint32_t went_offline = timestamp_now();
    T_ASSERT_TRUE((went_offline - my_last_online_ts) <= (BOOTSTRAP_AFTER_OFFLINE_SECS - BOOTSTRAP_FIRST_WAIT_SECS + 1),
                  "the timestamp is some seconds in the past, not hours");

    // HINT: it gets BOOTSTRAP_FIRST_WAIT_SECS (2) seconds to come back by itself, then it bootstraps
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline), "not at once");
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline + 1), "not after 1 second");
    T_ASSERT_TRUE(offline_bootstrap_is_due(went_offline + 4), "after 4 seconds");

    // HINT: the main loop has bootstrapped and has set the timestamp. the next try is 30 seconds later
    my_last_online_ts = went_offline;
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline + 1), "not 1 second after a bootstrap");
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline + BOOTSTRAP_AFTER_OFFLINE_SECS), "not after 30 seconds");
    T_ASSERT_TRUE(offline_bootstrap_is_due(went_offline + BOOTSTRAP_AFTER_OFFLINE_SECS + 1), "after 31 seconds");
    T_ASSERT_TRUE(offline_bootstrap_is_due(went_offline + 3600), "and of course after 1 hour");

    // HINT: while the proxy is online it never bootstraps, however old the timestamp is
    self_connection_status_cb(t_tox, TOX_CONNECTION_UDP, NULL);
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline + 3600), "online with UDP");
    self_connection_status_cb(t_tox, TOX_CONNECTION_TCP, NULL);
    T_ASSERT_FALSE(offline_bootstrap_is_due(went_offline + 3600), "online with TCP");

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("startup and main loop");
    RUN_TEST(test_command_line_options);
    RUN_TEST(test_command_line_exit_codes);
    RUN_TEST(test_main_with_version_option);
    RUN_TEST(test_bootstrap_error_names);
    RUN_TEST(test_bootstrap_nodes);
    RUN_TEST(test_shuffle);
    RUN_TEST(test_time_functions);
    RUN_TEST(test_callbacks_can_be_registered);
    RUN_TEST(test_main_loop_stops_on_sigint);
    RUN_TEST(test_main_loop_offline_waits_before_bootstrap);
    RUN_TEST(test_offline_bootstrap_timing);
    SUITE_END();
    return test_summary("startup and main loop");
}
