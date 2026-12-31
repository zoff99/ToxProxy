/*
 ============================================================================
 Name        : ToxProxy.c
 Authors     : Thomas Käfer, Zoff
 Copyright   : 2019 - 2024

Zoff sagt: wichtig: erste relay message am 20.08.2019 um 20:31 gesendet und richtig angezeigt.

 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU Affero General Public License as
 published by the Free Software Foundation, either version 3 of the
 License, or (at your option) any later version.

 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 GNU Affero General Public License for more details.

 You should have received a copy of the GNU Affero General Public License
 along with this program. If not, see <https://www.gnu.org/licenses/>.

 ============================================================================
 */

#define _GNU_SOURCE

// ----------- version -----------
// ----------- version -----------
#define VERSION_MAJOR 2
#define VERSION_MINOR 1
#define VERSION_PATCH 2
#if defined(__SANITIZE_ADDRESS__)
    static const char global_version_string[] = "2.1.2-ASAN";
#else
    static const char global_version_string[] = "2.1.2";
#endif

// ----------- version -----------
// ----------- version -----------

// define this to write my own tox id to a text file
#define WRITE_MY_TOXID_TO_FILE

// define this to have the log statements also printed to stdout and not only into logfile
// #define LOG2STDOUT

// define this so every run creates a new (timestamped) logfile and doesn't overwrite previous logfiles.
// #define UNIQLOGFILE


#include <ctype.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <getopt.h>
#include <fcntl.h>
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <sodium.h>
#include <sodium/utils.h>

#include "tox/tox.h"
#include "tox/toxutil.h"
#include "tox/mid_roster.h"

#include "sql_tables/gen/csorma_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef UNUSED
#elif defined(__GNUC__)
# define UNUSED(x) UNUSED_ ## x __attribute__((unused))
#elif defined(__LCLINT__)
# define UNUSED(x) /*@unused@*/ x
#else
# define UNUSED(x) x
#endif

#ifdef UNUSED_FUNCTION
#elif defined(__GNUC__) || defined(__clang__)
# define UNUSED_FUNCTION(x) __attribute__((__unused__)) x
#elif defined(__LCLINT__)
# define UNUSED_FUNCTION(x) /*@unused@*/ x
#else
# define UNUSED_FUNCTION(x) x
#endif

// -------- bin2upper_case_hex (the out "_B2UH_buf" will have a NULL terminator at the end) --------
#define TO_UPPER_HEX_CHAR(val) ((val) < 10 ? (val) + '0' : (val) - 10 + 'A')
#define TO_UPPER_HEX_STRING(buffer, hex_buffer, size) do { \
    for (int32_t i = 0; i < (int32_t)size; i++) { \
        hex_buffer[2*i] = TO_UPPER_HEX_CHAR((buffer[i] >> 4) & 0xF); \
        hex_buffer[2*i + 1] = TO_UPPER_HEX_CHAR(buffer[i] & 0xF); \
    } \
} while(0)
//
//
// HINT: buffer -> const char* input buffer with bytes
//       size   -> length in bytes of the input buffer WITHOUT NULL terminator
//
#define B2UH(buffer, size, _B2UH_buf) do { \
    TO_UPPER_HEX_STRING(buffer, _B2UH_buf, size); \
    _B2UH_buf[2*size] = '\0'; \
} while(0)
// -------- bin2upper_case_hex (the out buffer will have a NULL terminator at the end) --------

// -------- any_case_hex2bin (the in buffer "hex_str" must have a NULL terminator at the end, the out buffer will NOT be NULL terminated) --------
// WARNING: !! if you put garbage in you get garbabe out !!
#define HEX_TO_BYTE_UPPER(hex) ((hex >= 'A' && hex <= 'F') ? (hex - 'A' + 10) : (hex - '0'))
#define HEX_TO_BYTE_LOWER(hex) ((hex >= 'a' && hex <= 'f') ? (hex - 'a' + 10) : (hex - '0'))
#define HEX_TO_BYTE_CASE(hex) ((hex >= 'A' && hex <= 'F') ? (HEX_TO_BYTE_UPPER(hex)) : (HEX_TO_BYTE_LOWER(hex)))
#define H2B(hex_str, _H2B_buf) \
    do { \
        int i; \
        for (i = 0; hex_str[2 * i] && hex_str[2 * i + 1]; ++i) { \
            _H2B_buf[i] = (HEX_TO_BYTE_CASE(hex_str[2 * i]) << 4) + HEX_TO_BYTE_CASE(hex_str[2 * i + 1]); \
        } \
    } while (0)
// WARNING: !! if you put garbage in you get garbabe out !!
// -------- any_case_hex2bin (the in buffer "hex_str" must have a NULL terminator at the end, the out buffer will NOT be NULL terminated) --------


// -------- create a csorma uppercase hex string from bytebuffer statically allocated --------
#define ASSIGN_B2UH_CSB(assign_var, bytebuf, bytebuf_len) do { \
    char x_uhex[2*bytebuf_len + 1]; \
    B2UH(bytebuf, bytebuf_len, x_uhex); \
    assign_var = csb(x_uhex); \
} while(0)
// -------- create a csorma uppercase hex string from bytebuffer statically allocated --------


static char *NOTIFICATION__device_token = NULL;
static const char *NOTIFICATION_GOTIFY_UP_PREFIX = "https://";
static const char *LOV_KEY_PUSHTOKEN = "PUSHTOKEN";

const uint32_t ORMA_TARGET_DB_SCHEMA = 3; // must start at "1". increase on every schema update.

#define NOTI__device_token_min_len 5
#define NOTI__device_token_max_len 300

#define NOTIFICATION_METHOD_NONE 0
#define NOTIFICATION_METHOD_UNIFIEDPUSH 3

#define NOTIFICATION_METHOD NOTIFICATION_METHOD_UNIFIEDPUSH

#if NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH
#include <curl/curl.h>
#endif

typedef struct DHT_node {
    const char *ip;
    uint16_t port;
    const char key_hex[TOX_PUBLIC_KEY_SIZE * 2 + 1];
    unsigned char key_bin[TOX_PUBLIC_KEY_SIZE];
} DHT_node;

typedef enum LOGLEVEL {
    LOGLEVEL_ERROR = 0,
    LOGLEVEL_WARN = 1,
    LOGLEVEL_INFO = 2,
    LOGLEVEL_DEBUG = 9,
} LOGLEVEL;

#define CURRENT_LOG_LEVEL LOGLEVEL_INFO // log everything including and (numerically) below the CURRENT_LOG_LEVEL
#define c_sleep(x) usleep_usec(1000*(x))
#define CLEAR(x) memset(&(x), 0, sizeof(x))


typedef enum CONTROL_PROXY_MESSAGE_TYPE {
    CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY = 175,
    CONTROL_PROXY_MESSAGE_TYPE_PROXY_PUBKEY_FOR_FRIEND = 176,
    CONTROL_PROXY_MESSAGE_TYPE_ALL_MESSAGES_SENT = 177,
    CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH = 178,
    CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN = 179,
    CONTROL_PROXY_MESSAGE_TYPE_PUSH_URL_FOR_FRIEND = 181,
    CONTROL_PROXY_MESSAGE_TYPE_GROUP_ID_FOR_PROXY = 182
} CONTROL_PROXY_MESSAGE_TYPE;

FILE *logfile = NULL;
#ifndef UNIQLOGFILE
const char *log_filename = "toxblinkenwall.log";
#endif

const char *save_dir = "./db/";
const char *savedata_filename = "./db/savedata.tox";
const char *savedata_tmp_filename = "./db/savedata.tox.tmp";
const char *legacy_masterpubkey_filename = "./db/toxproxymasterpubkey.txt";

const char *dbfilename = "toxproxy.db";


const char *empty_log_message = "empty log message received!";
const char *msgsDir = "./messages";

const char *my_owm_name = "ToxProxy";

#ifdef WRITE_MY_TOXID_TO_FILE
const char *my_toxid_filename_txt = "toxid.txt";
const char *my_toxid_filename_txt2 = "./db/toxid.txt";
#endif

const char *shell_cmd__onstart = "./scripts/on_start.sh 2> /dev/null";
const char *shell_cmd__ononline = "./scripts/on_online.sh 2> /dev/null";
const char *shell_cmd__onoffline = "./scripts/on_offline.sh 2> /dev/null";
uint32_t my_last_online_ts = 0;
#define BOOTSTRAP_AFTER_OFFLINE_SECS 30
TOX_CONNECTION my_connection_status = TOX_CONNECTION_NONE;

#define SYNC_TIMEOUT_SEC 3
typedef enum {
    SYNC_IDLE,
    SYNC_RECEIVING
} SyncState;

SyncState g_sync_state = SYNC_IDLE;
time_t g_last_received_time = 0;

#define STALE_TIME_SECS (24 * 3600) // 24 hours in seconds

#define TWO_HOURS_IN_MILLIS (2 * 3600 * 1000) // 2 hours in millis

#define MAX_READ_FILE_SIZE (100 * 1024 * 1024) // never read files larger than 100 MiB into memory

#define MAX_FILES_IN_ONE_MESSAGE_DIR 2000 // limit MSG files per directory
#define MAX_ANSWER_FILES_IN_ONE_MESSAGE_DIR 2000 // limit ACK files per directory

uint32_t tox_public_key_hex_size = 0; //initialized in main
uint32_t tox_public_key_hex_size_without_null_termin = 0; //initialized in main
uint32_t tox_address_hex_size = 0; //initialized in main
uint32_t tox_address_hex_size_without_null_termin = 0; //initialized in main

const uint32_t tox_group_key_hex_size = TOX_GROUP_CHAT_ID_SIZE * 2 + 1;
const uint32_t tox_group_key_hex_size_without_null_termin = TOX_GROUP_CHAT_ID_SIZE * 2;

int tox_loop_running = 1;
bool masterIsOnline = false;
#define PROXY_PORT_TOR_DEFAULT 9050
int use_tor = 0;

pthread_t notification_thread;
int notification_thread_stop = 1;
int need_send_notification = 0;

OrmaDatabase *o = NULL;

MidState *g_mid_state = NULL;

// functions defs ------------
int ping_push_service();
void on_group_id_received(const char *groupidhex);
// functions defs ------------


const char *name0_list[] = {
"Sophia", "Emma", "Olivia", "Isabella", "Ava", "Mia", "Emily", "Abigail", "Madison", "Elizabeth", "Charlotte", "Avery", "Sofia", "Chloe", "Ella", "Harper", "Amelia", "Aubrey", "Addison", "Evelyn", "Natalie", "Grace", "Hannah", "Zoey", "Victoria", "Lillian", "Lily", "Brooklyn", "Samantha", "Layla", "Zoe", "Audrey", "Leah", "Allison", "Anna", "Aaliyah", "Savannah", "Gabriella", "Camila", "Aria", "Kaylee", "Scarlett", "Hailey", "Arianna", "Riley", "Alexis", "Nevaeh", "Sarah", "Claire", "Sadie", "Peyton", "Aubree", "Serenity", "Ariana", "Genesis", "Penelope", "Alyssa", "Bella", "Taylor", "Alexa", "Kylie", "Mackenzie", "Caroline", "Kennedy", "Autumn", "Lucy", "Ashley", "Madelyn", "Violet", "Stella", "Brianna", "Maya", "Skylar", "Ellie", "Julia", "Sophie", "Katherine", "Mila", "Khloe", "Paisley", "Annabelle", "Alexandra", "Nora", "Melanie", "London", "Gianna", "Naomi", "Eva", "Faith", "Madeline", "Lauren", "Nicole", "Ruby", "Makayla", "Kayla", "Lydia", "Piper", "Sydney", "Jocelyn", "Morgan", "Kimberly", "Molly", "Jasmine", "Reagan", "Bailey", "Eleanor", "Alice", "Trinity", "Rylee", "Andrea", "Hadley", "Maria", "Brooke", "Mariah", "Isabelle", "Brielle", "Mya", "Quinn", "Vivian", "Natalia", "Mary", "Liliana", "Payton", "Lilly", "Eliana", "Jade", "Cora", "Paige", "Valentina", "Kendall", "Clara", "Elena", "Jordyn", "Kaitlyn", "Delilah", "Isabel", "Destiny", "Rachel", "Amy", "Mckenzie", "Gabrielle", "Brooklynn", "Katelyn", "Laila", "Aurora", "Ariel", "Angelina", "Aliyah", "Juliana", "Vanessa", "Adriana", "Ivy", "Lyla", "Sara", "Willow", "Reese", "Hazel", "Eden", "Elise", "Josephine", "Kinsley", "Ximena", "Jessica", "Londyn", "Makenzie", "Gracie", "Isla", "Michelle", "Valerie", "Kylee", "Melody", "Catherine", "Adalynn", "Jayla", "Alexia", "Valeria", "Adalyn", "Rebecca", "Izabella", "Alaina", "Margaret", "Alana", "Alivia", "Kate", "Luna", "Norah", "Kendra", "Summer", "Ryleigh", "Julianna", "Jennifer", "Lila", "Hayden", "Emery", "Stephanie", "Angela", "Fiona", "Daisy", "Presley", "Eliza", "Harmony", "Melissa", "Giselle", "Keira", "Kinley", "Alayna", "Alexandria", "Emilia", "Marley", "Arabella", "Emerson", "Adelyn", "Brynn", "Lola", "Leila", "Mckenna", "Aniyah", "Athena", "Genevieve", "Allie", "Gabriela", "Daniela", "Cecilia", "Rose", "Adrianna", "Callie", "Jenna", "Esther", "Haley", "Leilani", "Maggie", "Adeline", "Hope", "Jaylah", "Amaya", "Maci", "Ana", "Juliet", "Jacqueline", "Charlie", "Lucia", "Tessa", "Camille", "Katie", "Miranda", "Lexi", "Makenna", "Jada", "Delaney", "Cassidy", "Alina", "Georgia", "Iris", "Ashlyn", "Kenzie", "Megan", "Anastasia", "Paris", "Shelby", "Jordan", "Danielle", "Lilliana", "Sienna", "Teagan", "Josie", "Angel", "Parker", "Mikayla", "Brynlee", "Diana", "Chelsea", "Kathryn", "Erin", "Annabella", "Kaydence", "Lyric", "Arya", "Madeleine", "Kayleigh", "Vivienne", "Sabrina", "Cali", "Raelynn", "Leslie", "Kyleigh", "Ayla", "Nina", "Amber", "Daniella", "Finley", "Olive", "Miriam", "Dakota", "Elliana", "Juliette", "Noelle", "Alison", "Amanda", "Alessandra", "Evangeline", "Phoebe", "Bianca", "Christina", "Yaretzi", "Raegan", "Kelsey", "Lilah", "Fatima", "Kiara", "Elaina", "Cadence", "Nyla", "Addyson", "Giuliana", "Alondra", "Gemma", "Ashlynn", "Carly", "Kyla", "Alicia", "Adelaide", "Laura", "Allyson", "Charlee", "Nadia", "Mallory", "Heaven", "Cheyenne", "Ruth", "Tatum", "Lena", "Ainsley", "Amiyah", "Journey", "Malia", "Haylee", "Veronica", "Eloise", "Myla", "Mariana", "Jillian", "Joanna", "Madilyn", "Baylee", "Selena", "Briella", "Sierra", "Rosalie", "Gia", "Briana", "Talia", "Abby", "Heidi", "Annie", "Jane", "Maddison", "Kira", "Carmen", "Lucille", "Harley", "Macy", "Skyler", "Kali", "June", "Elsie", "Kamila", "Adelynn", "Arielle", "Kelly", "Scarlet", "Rylie", "Haven", "Marilyn", "Aubrie", "Kamryn", "Kara", "Hanna", "Averie", "Marissa", "Jayda", "Jazmine", "Camryn", "Everly", "Jazmin", "Lia", "Karina", "Maliyah", "Miley", "Bethany", "Mckinley", "Jayleen", "Esmeralda", "Macie", "Aleah", "Catalina", "Nayeli", "Daphne", "Janelle", "Camilla", "Madelynn", "Kyra", "Addisyn", "Aylin", "Julie", "Caitlyn", "Sloane", "Gracelyn", "Elle", "Helen", "Michaela", "Serena", "Lana", "Angelica", "Raelyn", "Nylah", "Karen", "Emely", "Bristol", "Sarai", "Alejandra", "Brittany", "Vera", "April", "Francesca", "Logan", "Rowan", "Skye", "Sasha", "Carolina", "Kassidy", "Miracle", "Ariella", "Tiffany", "Itzel", "Justice", "Ada", "Brylee", "Jazlyn", "Dahlia", "Julissa", "Kaelyn", "Savanna", "Kennedi", "Anya", "Viviana", "Cataleya", "Jayden", "Sawyer", "Holly", "Kaylie", "Blakely", "Kailey", "Jimena", "Melany", "Emmalyn", "Guadalupe", "Sage", "Annalise", "Cassandra", "Madisyn", "Anabelle", "Kaylin", "Amira", "Crystal", "Elisa", "Caitlin", "Lacey", "Rebekah", "Celeste", "Danna", "Marlee", "Gwendolyn", "Joselyn", "Karla", "Joy", "Audrina", "Janiyah", "Anaya", "Malaysia", "Annabel", "Kadence", "Zara", "Imani", "Maeve", "Priscilla", "Phoenix", "Aspen", "Katelynn", "Dylan", "Eve", "Jamie", "Lexie", "Jaliyah", "Kailyn", "Lilian", "Braelyn", "Angie", "Lauryn", "Cynthia", "Emersyn", "Lorelei", "Monica", "Alanna", "Brinley", "Sylvia", "Journee", "Nia", "Aniya", "Breanna", "Fernanda", "Lillie", "Amari", "Charley", "Lilyana", "Luciana", "Raven", "Kaliyah", "Emilee", "Anne", "Bailee", "Hallie", "Zariah", "Bridget", "Annika", "Gloria", "Zuri", "Madilynn", "Elsa", "Nova", "Kiley", "Johanna", "Liberty", "Rosemary", "Aleena", "Courtney", "Madalyn", "Aryanna", "Tatiana", "Angelique", "Harlow", "Leighton", "Hayley", "Skyla", "Kenley", "Tiana", "Dayana", "Evelynn", "Selah", "Helena", "Blake", "Virginia", "Cecelia", "Nathalie", "Jaycee", "Danica", "Dulce", "Gracelynn", "Ember", "Evie", "Anika", "Emilie", "Erica", "Tenley", "Anabella", "Liana", "Cameron", "Braylee", "Aisha", "Charleigh", "Hattie", "Leia", "Lindsey", "Marie", "Regina", "Isis", "Alyson", "Anahi", "Elyse", "Felicity", "Jaelyn", "Amara", "Natasha", "Samara", "Lainey", "Daleyza", "Miah", "Melina", "River", "Amani", "Aileen", "Jessie", "Whitney", "Beatrice", "Caylee", "Greta", "Jaelynn", "Milan", "Millie", "Lea", "Marina", "Kaylynn", "Kenya", "Mariam", "Amelie", "Kaia", "Maleah", "Ally", "Colette", "Elisabeth", "Dallas", "Erika", "Karlee", "Alayah", "Alani", "Farrah", "Bria", "Madalynn", "Mikaela", "Adelina", "Amina", "Cara", "Jaylynn", "Leyla", "Nataly", "Braelynn", "Kiera", "Laylah", "Paislee", "Desiree", "Malaya", "Azalea", "Kensley", "Shiloh", "Brenda", "Lylah", "Addilyn", "Amiya", "Amya", "Maia", "Irene", "Ryan", "Jasmin", "Linda", "Adele", "Matilda", "Emelia", "Emmy", "Juniper", "Saige", "Ciara", "Estrella", "Jaylee", "Jemma", "Meredith", "Myah", "Rosa", "Teresa", "Yareli", "Kimber", "Madyson", "Claudia", "Maryam", "Zoie", "Kathleen", "Mira", "Paityn", "Isabela", "Perla", "Sariah", "Sherlyn", "Paola", "Shayla", "Winter", "Mae", "Simone", "Laney", "Pearl", "Ansley", "Jazlynn", "Patricia", "Aliana", "Brenna", "Armani", "Giana", "Lindsay", "Natalee", "Lailah", "Siena", "Nancy", "Raquel", "Willa", "Lilianna", "Frances", "Halle", "Janessa", "Kynlee", "Tori", "Leanna", "Bryanna", "Ellen", "Alma", "Lizbeth", "Wendy", "Chaya", "Christine", "Elianna", "Mabel", "Clarissa", "Kassandra", "Mollie", "Charli", "Diamond", "Kristen", "Coraline", "Mckayla", "Ariah", "Arely", "Blair", "Edith", "Joslyn", "Hailee", "Jaylene", "Chanel", "Alia", "Reyna", "Casey", "Clare", "Dana", "Alena", "Averi", "Alissa", "Demi", "Aiyana", "Leona", "Kailee", "Karsyn", "Kallie", "Taryn", "Corinne", "Rayna", "Asia", "Jaylin", "Noemi", "Carlee", "Abbigail", "Aryana", "Ayleen", "Eileen", "Livia", "Lillianna", "Mara", "Danika", "Mina", "Aliya", "Paloma", "Aimee", "Kaya", "Kora", "Tabitha", "Denise", "Hadassah", "Kayden", "Monroe", "Briley", "Celia", "Sandra", "Elaine", "Hana", "Jolie", "Kristina", "Myra", "Milana", "Lisa", "Renata", "Zariyah", "Adrienne", "America", "Emmalee", "Zaniyah", "Celine", "Cherish", "Jaida", "Kimora", "Mariyah", "Avah", "Nola", "Iliana", "Chana", "Cindy", "Janiya", "Carolyn", "Marisol", "Maliah", "Galilea", "Kiana", "Milania", "Alaya", "Bryn", "Emory", "Lorelai", "Jocelynn", "Yamileth", "Martha", "Jenny", "Keyla", "Alyvia", "Wren", "Dorothy", "Jordynn", "Amirah", "Nathaly", "Taliyah", "Zaria", "Deborah", "Elin", "Rylan", "Aubrianna", "Yasmin", "Julianne", "Zion", "Roselyn", "Salma", "Ivanna", "Joyce", "Paulina", "Lilith", "Saniyah", "Janae", "Aubrielle", "Ayanna", "Henley", "Sutton", "Aurelia", "Lesly", "Remi", "Britney", "Heather", "Barbara", "Bryleigh", "Emmalynn", "Kaitlynn", "Elliot", "Milena", "Susan", "Ariyah", "Kyndall", "Paula", "Thalia", "Aubri", "Kaleigh", "Tegan", "Yaritza", "Angeline", "Mercy", "Kairi", "Kourtney", "Krystal", "Carla", "Carter", "Mercedes", "Alannah", "Lina", "Sonia", "Kenia", "Everleigh", "Ivory", "Sloan", "Abril", "Alisha", "Katalina", "Carlie", "Lara", "Laurel", "Scarlette", "Carley", "Dixie", "Miya", "Micah", "Regan", "Samiyah", "Charlize", "Sharon", "Rosie", "Aviana", "Aleigha", "Gwyneth", "Sky", "Estella", "Hadlee", "Luz", "Patience", "Temperance", "Ingrid", "Raina", "Libby", "Jurnee", "Zahra", "Belen", "Jewel", "Anabel", "Marianna", "Renee", "Rory", "Elliott", "Karlie", "Saylor", "Deanna", "Freya", "Lilia", "Marjorie", "Sidney", "Tara", "Azaria", "Campbell", "Kai", "Ann", "Destinee", "Ariya", "Lilyanna", "Avianna", "Macey", "Shannon", "Lennon", "Saniya", "Haleigh", "Jolene", "Liv", "Oakley", "Esme", "Hunter", "Aliza", "Amalia", "Annalee", "Evalyn", "Giavanna", "Karis", "Kaylen", "Rayne", "Audriana", "Emerie", "Giada", "Harlee", "Kori", "Margot", "Abrielle", "Ellison", "Gwen", "Moriah", "Wynter", "Alisson", "Belinda", "Cristina", "Lillyana", "Neriah", "Rihanna", "Tamia", "Rivka", "Annabell", "Araceli", "Ayana", "Emmaline", "Giovanna", "Kylah", "Kailani", "Karissa", "Nahla", "Zainab", "Devyn", "Karma", "Marleigh", "Meadow", "India", "Kaiya", "Sarahi", "Audrianna", "Natalya", "Bayleigh", "Estelle", "Kaidence", "Kaylyn", "Magnolia", "Princess", "Avalyn", "Ireland", "Jayde", "Roxanne", "Alaysia", "Amia", "Astrid", "Karly", "Dalilah", "Makena", "Penny", "Ryann", "Charity", "Judith", "Kenna", "Tess", "Tinley", "Collins", "Noah", "Liam", "Jacob", "Mason", "William", "Ethan", "Michael", "Alexander", "Jayden", "Daniel", "Elijah", "Aiden", "James", "Benjamin", "Matthew", "Jackson", "Logan", "David", "Anthony", "Joseph", "Joshua", "Andrew", "Lucas", "Gabriel", "Samuel", "Christopher", "John", "Dylan", "Isaac", "Ryan", "Nathan", "Carter", "Caleb", "Luke", "Christian", "Hunter", "Henry", "Owen", "Landon", "Jack", "Wyatt", "Jonathan", "Eli", "Isaiah", "Sebastian", "Jaxon", "Julian", "Brayden", "Gavin", "Levi", "Aaron", "Oliver", "Jordan", "Nicholas", "Evan", "Connor", "Charles", "Jeremiah", "Cameron", "Adrian", "Thomas", "Robert", "Tyler", "Colton", "Austin", "Jace", "Angel", "Dominic", "Josiah", "Brandon", "Ayden", "Kevin", "Zachary", "Parker", "Blake", "Jose", "Chase", "Grayson", "Jason", "Ian", "Bentley", "Adam", "Xavier", "Cooper", "Justin", "Nolan", "Hudson", "Easton", "Jase", "Carson", "Nathaniel", "Jaxson", "Kayden", "Brody", "Lincoln", "Luis", "Tristan", "Damian", "Camden", "Juan", "Vincent", "Bryson", "Ryder", "Asher", "Carlos", "Jesus", "Micah", "Maxwell", "Mateo", "Alex", "Max", "Leo", "Elias", "Cole", "Miles", "Silas", "Bryce", "Eric", "Brantley", "Sawyer", "Declan", "Braxton", "Kaiden", "Colin", "Timothy", "Santiago", "Antonio", "Giovanni", "Hayden", "Diego", "Leonardo", "Bryan", "Miguel", "Roman", "Jonah", "Steven", "Ivan", "Kaleb", "Wesley", "Richard", "Jaden", "Victor", "Ezra", "Joel", "Edward", "Jayce", "Aidan", "Preston", "Greyson", "Brian", "Kaden", "Ashton", "Alan", "Patrick", "Kyle", "Riley", "George", "Jesse", "Jeremy", "Marcus", "Harrison", "Jude", "Weston", "Ryker", "Alejandro", "Jake", "Axel", "Grant", "Maddox", "Theodore", "Emmanuel", "Cayden", "Emmett", "Brady", "Bradley", "Gael", "Malachi", "Oscar", "Abel", "Tucker", "Jameson", "Caden", "Abraham", "Mark", "Sean", "Ezekiel", "Kenneth", "Gage", "Everett", "Kingston", "Nicolas", "Zayden", "King", "Bennett", "Calvin", "Avery", "Tanner", "Paul", "Kai", "Maximus", "Rylan", "Luca", "Graham", "Omar", "Derek", "Jayceon", "Jorge", "Peter", "Peyton", "Devin", "Collin", "Andres", "Jaiden", "Cody", "Zane", "Amir", "Corbin", "Francisco", "Xander", "Eduardo", "Conner", "Javier", "Jax", "Myles", "Griffin", "Iker", "Garrett", "Damien", "Simon", "Zander", "Seth", "Travis", "Charlie", "Cristian", "Trevor", "Zion", "Lorenzo", "Dean", "Gunner", "Chance", "Elliot", "Lukas", "Cash", "Elliott", "Israel", "Manuel", "Josue", "Jasper", "Keegan", "Finn", "Spencer", "Stephen", "Fernando", "Ricardo", "Mario", "Jeffrey", "Shane", "Clayton", "Reid", "Erick", "Cesar", "Paxton", "Martin", "Raymond", "Judah", "Trenton", "Johnny", "Andre", "Tyson", "Beau", "Landen", "Caiden", "Maverick", "Dominick", "Troy", "Kyler", "Hector", "Cruz", "Beckett", "Johnathan", "Donovan", "Edwin", "Kameron", "Marco", "Drake", "Edgar", "Holden", "Rafael", "Dante", "Jaylen", "Emiliano", "Waylon", "Andy", "Alexis", "Rowan", "Felix", "Drew", "Emilio", "Gregory", "Karter", "Brooks", "Dallas", "Lane", "Anderson", "Jared", "Skyler", "Angelo", "Shawn", "Aden", "Erik", "Dalton", "Fabian", "Sergio", "Milo", "Louis", "Titus", "Kendrick", "Braylon", "August", "Dawson", "Reed", "Emanuel", "Arthur", "Jett", "Leon", "Brendan", "Frank", "Marshall", "Emerson", "Desmond", "Derrick", "Colt", "Karson", "Messiah", "Zaiden", "Braden", "Amari", "Roberto", "Romeo", "Joaquin", "Malik", "Walter", "Brennan", "Pedro", "Knox", "Nehemiah", "Julius", "Grady", "Allen", "Ali", "Archer", "Kamden", "Dakota", "Maximiliano", "Ruben", "Quinn", "Barrett", "Tate", "Corey", "Adan", "Braylen", "Marcos", "Remington", "Phillip", "Kason", "Major", "Kellan", "Cohen", "Walker", "Gideon", "Taylor", "River", "Jayson", "Brycen", "Abram", "Cade", "Matteo", "Dillon", "Damon", "Dexter", "Kolton", "Phoenix", "Noel", "Brock", "Porter", "Philip", "Enrique", "Leland", "Ty", "Esteban", "Danny", "Jay", "Gerardo", "Keith", "Kellen", "Gunnar", "Armando", "Zachariah", "Orion", "Ismael", "Colby", "Pablo", "Ronald", "Atticus", "Trey", "Quentin", "Ryland", "Kash", "Raul", "Enzo", "Julio", "Darius", "Rodrigo", "Landyn", "Donald", "Bruce", "Jakob", "Kade", "Ari", "Keaton", "Albert", "Muhammad", "Rocco", "Solomon", "Rhett", "Cason", "Jaime", "Scott", "Chandler", "Mathew", "Maximilian", "Russell", "Dustin", "Ronan", "Tony", "Cyrus", "Jensen", "Hugo", "Saul", "Trent", "Deacon", "Davis", "Colten", "Malcolm", "Mohamed", "Devon", "Izaiah", "Randy", "Ibrahim", "Jerry", "Prince", "Tristen", "Alec", "Chris", "Dennis", "Clark", "Gustavo", "Mitchell", "Rory", "Jamison", "Leonel", "Finnegan", "Pierce", "Nash", "Kasen", "Khalil", "Darren", "Moses", "Issac", "Adriel", "Lawrence", "Braydon", "Jaxton", "Alberto", "Justice", "Curtis", "Larry", "Warren", "Zayne", "Yahir", "Jimmy", "Uriel", "Finley", "Nico", "Thiago", "Armani", "Jacoby", "Jonas", "Rhys", "Casey", "Tobias", "Frederick", "Jaxen", "Kobe", "Franklin", "Ricky", "Talon", "Ace", "Marvin", "Alonzo", "Arjun", "Jalen", "Alfredo", "Moises", "Sullivan", "Francis", "Case", "Brayan", "Alijah", "Arturo", "Lawson", "Raylan", "Mekhi", "Nikolas", "Carmelo", "Byron", "Nasir", "Reece", "Royce", "Sylas", "Ahmed", "Mauricio", "Beckham", "Roy", "Payton", "Raiden", "Korbin", "Maurice", "Ellis", "Aarav", "Johan", "Gianni", "Kayson", "Aldo", "Arian", "Isaias", "Jamari", "Kristopher", "Uriah", "Douglas", "Kane", "Milan", "Skylar", "Dorian", "Tatum", "Wade", "Cannon", "Quinton", "Bryant", "Toby", "Dane", "Sam", "Moshe", "Asa", "Mohammed", "Joe", "Kieran", "Roger", "Channing", "Daxton", "Ezequiel", "Orlando", "Matias", "Malakai", "Nathanael", "Zackary", "Boston", "Ahmad", "Dominik", "Lance", "Alvin", "Conor", "Odin", "Cullen", "Mohammad", "Deandre", "Benson", "Gary", "Blaine", "Carl", "Sterling", "Nelson", "Kian", "Salvador", "Luka", "Nikolai", "Nixon", "Niko", "Bowen", "Kyrie", "Brenden", "Callen", "Vihaan", "Luciano", "Terry", "Demetrius", "Raphael", "Ramon", "Xzavier", "Amare", "Rohan", "Reese", "Quincy", "Eddie", "Noe", "Yusuf", "London", "Hayes", "Jefferson", "Matthias", "Kelvin", "Terrance", "Madden", "Bentlee", "Layne", "Harvey", "Sincere", "Kristian", "Julien", "Melvin", "Harley", "Emmitt", "Neil", "Rodney", "Winston", "Hank", "Ayaan", "Ernesto", "Jeffery", "Alessandro", "Lucian", "Rex", "Wilson", "Mathias", "Memphis", "Princeton", "Santino", "Jon", "Tripp", "Lewis", "Trace", "Dax", "Eden", "Joey", "Nickolas", "Neymar", "Bruno", "Marc", "Crosby", "Cory", "Kendall", "Abdullah", "Allan", "Davion", "Hamza", "Soren", "Brentley", "Jasiah", "Edison", "Harper", "Tommy", "Morgan", "Zain", "Flynn", "Roland", "Theo", "Chad", "Lee", "Bobby", "Rayan", "Samson", "Brett", "Kylan", "Branson", "Bronson", "Ray", "Arlo", "Lennox", "Stanley", "Zechariah", "Kareem", "Micheal", "Reginald", "Alonso", "Casen", "Guillermo", "Leonard", "Augustus", "Tomas", "Billy", "Conrad", "Aryan", "Makai", "Elisha", "Westin", "Otto", "Adonis", "Jagger", "Keagan", "Dayton", "Leonidas", "Kyson", "Brodie", "Alden", "Aydin", "Valentino", "Harry", "Willie", "Yosef", "Braeden", "Marlon", "Terrence", "Lamar", "Shaun", "Aron", "Blaze", "Layton", "Duke", "Legend", "Jessie", "Terrell", "Clay", "Dwayne", "Felipe", "Kamari", "Gerald", "Kody", "Kole", "Maxim", "Omari", "Chaim", "Crew", "Lionel", "Vicente", "Bo", "Sage", "Rogelio", "Jermaine", "Gauge", "Will", "Emery", "Giovani", "Ronnie", "Elian", "Hendrix", "Javon", "Rayden", "Alexzander", "Ben", "Camron", "Jamarion", "Kolby", "Remy", "Jamal", "Urijah", "Jaydon", "Kyree", "Ariel", "Braiden", "Cassius", "Triston", "Jerome", "Junior", "Landry", "Wayne", "Killian", "Jamie", "Davian", "Lennon", "Samir", "Oakley", "Rene", "Ronin", "Tristian", "Darian", "Giancarlo", "Jadiel", "Amos", "Eugene", "Mayson", "Vincenzo", "Alfonso", "Brent", "Cain", "Callan", "Leandro", "Callum", "Darrell", "Atlas", "Fletcher", "Jairo", "Jonathon", "Kenny", "Tyrone", "Adrien", "Markus", "Thaddeus", "Zavier", "Marcel", "Marquis", "Misael", "Abdiel", "Draven", "Ishaan", "Lyric", "Ulises", "Jamir", "Marcelo", "Davin", "Bodhi", "Justus", "Mack", "Rudy", "Cedric", "Craig", "Frankie", "Javion", "Maxton", "Deshawn", "Jair", "Duncan", "Hassan", "Gibson", "Isiah", "Cayson", "Darwin", "Kale", "Kolten", "Lucca", "Kase", "Konner", "Konnor", "Randall", "Azariah", "Stefan", "Enoch", "Kymani", "Dominique", "Maximo", "Van", "Forrest", "Alvaro", "Gannon", "Jordyn", "Rolando", "Sonny", "Brice", "Coleman", "Yousef", "Aydan", "Ean", "Johnathon", "Quintin", "Semaj", "Cristopher", "Harlan", "Vaughn", "Zeke", "Axton", "Damion", "Jovanni", "Fisher", "Heath", "Ramiro", "Seamus", "Vance", "Yael", "Jadon", "Kamdyn", "Rashad", "Camdyn", "Jedidiah", "Santos", "Steve", "Chace", "Marley", "Brecken", "Kamryn", "Valentin", "Dilan", "Mike", "Krish", "Salvatore", "Brantlee", "Gilbert", "Turner", "Camren", "Franco", "Hezekiah", "Zaid", "Anders", "Deangelo", "Harold", "Joziah", "Mustafa", "Emory", "Jamar", "Reuben", "Royal", "Zayn", "Arnav", "Bently", "Gavyn", "Ares", "Ameer", "Juelz", "Rodolfo", "Titan", "Bridger", "Briggs", "Cortez", "Blaise", "Demarcus", "Rey", "Hugh", "Benton", "Giovanny", "Tristin", "Aidyn", "Jovani", "Jaylin", "Jorden", "Kaeden", "Clinton", "Efrain", "Kingsley", "Makhi", "Aditya", "Teagan", "Jericho", "Kamron", "Xavi", "Ernest", "Kaysen", "Zaire", "Deon", "Foster", "Lochlan", "Gilberto", "Gino", "Izayah", "Maison", "Miller", "Antoine", "Garrison", "Rylee", "Cristiano", "Dangelo", "Keenan", "Stetson", "Truman", "Brysen", "Jaycob", "Kohen", "Augustine", "Castiel", "Langston", "Magnus", "Osvaldo", "Reagan", "Sidney", "Tyree", "Yair", "Deegan", "Kalel", "Todd", "Alfred", "Anson", "Apollo", "Rowen", "Santana", "Ephraim", "Houston", "Jayse", "Leroy", "Pierre", "Tyrell", "Camryn", "Grey", "Yadiel", "Aaden", "Corban", "Denzel", "Jordy", "Kannon", "Branden", "Brendon", "Brenton", "Dario", "Jakobe", "Lachlan", "Thatcher", "Immanuel", "Camilo", "Davon", "Graeme", "Rocky", "Broderick", "Clyde", "Darien",
};
const int num_entries_name0_list = sizeof(name0_list) / sizeof(name0_list[0]);

const char *name1_list[] = {
"Smith", "Johnson", "Williams", "Brown", "Jones", "Miller", "Davis", "Garcia", "Rodriguez", "Wilson", "Martinez", "Anderson", "Taylor", "Thomas", "Hernandez", "Moore", "Martin", "Jackson", "Thompson", "White", "Lopez", "Lee", "Gonzalez", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Perez", "Hall", "Young", "Allen", "Sanchez", "Wright", "King", "Scott", "Green", "Baker", "Adams", "Nelson", "Hill", "Ramirez", "Campbell", "Mitchell", "Roberts", "Carter", "Phillips", "Evans", "Turner", "Torres", "Parker", "Collins", "Edwards", "Stewart", "Flores", "Morris", "Nguyen", "Murphy", "Rivera", "Cook", "Rogers", "Morgan", "Peterson", "Cooper", "Reed", "Bailey", "Bell", "Gomez", "Kelly", "Howard", "Ward", "Cox", "Diaz", "Richardson", "Wood", "Watson", "Brooks", "Bennett", "Gray", "James", "Reyes", "Cruz", "Hughes", "Price", "Myers", "Long", "Foster", "Sanders", "Ross", "Morales", "Powell", "Sullivan", "Russell", "Ortiz", "Jenkins", "Gutierrez", "Perry", "Butler", "Barnes", "Fisher", "Henderson", "Coleman", "Simmons", "Patterson", "Jordan", "Reynolds", "Hamilton", "Graham", "Kim", "Gonzales", "Alexander", "Ramos", "Wallace", "Griffin", "West", "Cole", "Hayes", "Chavez", "Gibson", "Bryant", "Ellis", "Stevens", "Murray", "Ford", "Marshall", "Owens", "Mcdonald", "Harrison", "Ruiz", "Kennedy", "Wells", "Alvarez", "Woods", "Mendoza", "Castillo", "Olson", "Webb", "Washington", "Tucker", "Freeman", "Burns", "Henry", "Vasquez", "Snyder", "Simpson", "Crawford", "Jimenez", "Porter", "Mason", "Shaw", "Gordon", "Wagner", "Hunter", "Romero", "Hicks", "Dixon", "Hunt", "Palmer", "Robertson", "Black", "Holmes", "Stone", "Meyer", "Boyd", "Mills", "Warren", "Fox", "Rose", "Rice", "Moreno", "Schmidt", "Patel", "Ferguson", "Nichols", "Herrera", "Medina", "Ryan", "Fernandez", "Weaver", "Daniels", "Stephens", "Gardner", "Payne", "Kelley", "Dunn", "Pierce", "Arnold", "Tran", "Spencer", "Peters", "Hawkins", "Grant", "Hansen", "Castro", "Hoffman", "Hart", "Elliott", "Cunningham", "Knight", "Bradley", "Carroll", "Hudson", "Duncan", "Armstrong", "Berry", "Andrews", "Johnston", "Ray", "Lane", "Riley", "Carpenter", "Perkins", "Aguilar", "Silva", "Richards", "Willis", "Matthews", "Chapman", "Lawrence", "Garza", "Vargas", "Watkins", "Wheeler", "Larson", "Carlson", "Harper", "George", "Greene", "Burke", "Guzman", "Morrison", "Munoz", "Jacobs", "Obrien", "Lawson", "Franklin", "Lynch", "Bishop", "Carr", "Salazar", "Austin", "Mendez", "Gilbert", "Jensen", "Williamson", "Montgomery", "Harvey", "Oliver", "Howell", "Dean", "Hanson", "Weber", "Garrett", "Sims", "Burton", "Fuller", "Soto", "Mccoy", "Welch", "Chen", "Schultz", "Walters", "Reid", "Fields", "Walsh", "Little", "Fowler", "Bowman", "Davidson", "May", "Day", "Schneider", "Newman", "Brewer", "Lucas", "Holland", "Wong", "Banks", "Santos", "Curtis", "Pearson", "Delgado", "Valdez", "Pena", "Rios", "Douglas", "Sandoval", "Barrett", "Hopkins", "Keller", "Guerrero", "Stanley", "Bates", "Alvarado", "Beck", "Ortega", "Wade", "Estrada", "Contreras", "Barnett", "Caldwell", "Santiago", "Lambert", "Powers", "Chambers", "Nunez", "Craig", "Leonard", "Lowe", "Rhodes", "Byrd", "Gregory", "Shelton", "Frazier", "Becker", "Maldonado", "Fleming", "Vega", "Sutton", "Cohen", "Jennings", "Parks", "Mcdaniel", "Watts", "Barker", "Norris", "Vaughn", "Vazquez", "Holt", "Schwartz", "Steele", "Benson", "Neal", "Dominguez", "Horton", "Terry", "Wolfe", "Hale", "Lyons", "Graves", "Haynes", "Miles", "Park", "Warner", "Padilla", "Bush", "Thornton", "Mccarthy", "Mann", "Zimmerman", "Erickson", "Fletcher", "Mckinney", "Page", "Dawson", "Joseph", "Marquez", "Reeves", "Klein", "Espinoza", "Baldwin", "Moran", "Love", "Robbins", "Higgins", "Ball", "Cortez", "Le", "Griffith", "Bowen", "Sharp", "Cummings", "Ramsey", "Hardy", "Swanson", "Barber", "Acosta", "Luna", "Chandler", "Blair", "Daniel", "Cross", "Simon", "Dennis", "Oconnor", "Quinn", "Gross", "Navarro", "Moss", "Fitzgerald", "Doyle", "Mclaughlin", "Rojas", "Rodgers", "Stevenson", "Singh", "Yang", "Figueroa", "Harmon", "Newton", "Paul", "Manning", "Garner", "Mcgee", "Reese", "Francis", "Burgess", "Adkins", "Goodman", "Curry", "Brady", "Christensen", "Potter", "Walton", "Goodwin", "Mullins", "Molina", "Webster", "Fischer", "Campos", "Avila", "Sherman", "Todd", "Chang", "Blake", "Malone", "Wolf", "Hodges", "Juarez", "Gill", "Farmer", "Hines", "Gallagher", "Duran", "Hubbard", "Cannon", "Miranda", "Wang", "Saunders", "Tate", "Mack", "Hammond", "Carrillo", "Townsend", "Wise", "Ingram", "Barton", "Mejia", "Ayala", "Schroeder", "Hampton", "Rowe", "Parsons", "Frank", "Waters", "Strickland", "Osborne", "Maxwell", "Chan", "Deleon", "Norman", "Harrington", "Casey", "Patton", "Logan", "Bowers", "Mueller", "Glover", "Floyd", "Hartman", "Buchanan", "Cobb", "French", "Kramer", "Mccormick", "Clarke", "Tyler", "Gibbs", "Moody", "Conner", "Sparks", "Mcguire", "Leon", "Bauer", "Norton", "Pope", "Flynn", "Hogan", "Robles", "Salinas", "Yates", "Lindsey", "Lloyd", "Marsh", "Mcbride", "Owen", "Solis", "Pham", "Lang", "Pratt", "Lara", "Brock", "Ballard", "Trujillo", "Shaffer", "Drake", "Roman", "Aguirre", "Morton", "Stokes", "Lamb", "Pacheco", "Patrick", "Cochran", "Shepherd", "Cain", "Burnett", "Hess", "Li", "Cervantes", "Olsen", "Briggs", "Ochoa", "Cabrera", "Velasquez", "Montoya", "Roth", "Meyers", "Cardenas", "Fuentes", "Weiss", "Hoover", "Wilkins", "Nicholson", "Underwood", "Short", "Carson", "Morrow", "Colon", "Holloway", "Summers", "Bryan", "Petersen", "Mckenzie", "Serrano", "Wilcox", "Carey", "Clayton", "Poole", "Calderon", "Gallegos", "Greer", "Rivas", "Guerra", "Decker", "Collier", "Wall", "Whitaker", "Bass", "Flowers", "Davenport", "Conley", "Houston", "Huff", "Copeland", "Hood", "Monroe", "Massey", "Roberson", "Combs", "Franco", "Larsen", "Pittman", "Randall", "Skinner", "Wilkinson", "Kirby", "Cameron", "Bridges", "Anthony", "Richard", "Kirk", "Bruce", "Singleton", "Mathis", "Bradford", "Boone", "Abbott", "Charles", "Allison", "Sweeney", "Atkinson", "Horn", "Jefferson", "Rosales", "York", "Christian", "Phelps", "Farrell", "Castaneda", "Nash", "Dickerson", "Bond", "Wyatt", "Foley", "Chase", "Gates", "Vincent", "Mathews", "Hodge", "Garrison", "Trevino", "Villarreal", "Heath", "Dalton", "Valencia", "Callahan", "Hensley", "Atkins", "Huffman", "Roy", "Boyer", "Shields", "Lin", "Hancock", "Grimes", "Glenn", "Cline", "Delacruz", "Camacho", "Dillon", "Parrish", "Oneill", "Melton", "Booth", "Kane", "Berg", "Harrell", "Pitts", "Savage", "Wiggins", "Brennan", "Salas", "Marks", "Russo", "Sawyer", "Baxter", "Golden", "Hutchinson", "Liu", "Walter", "Mcdowell", "Wiley", "Rich", "Humphrey", "Johns", "Koch", "Suarez", "Hobbs", "Beard", "Gilmore", "Ibarra", "Keith", "Macias", "Khan", "Andrade", "Ware", "Stephenson", "Henson", "Wilkerson", "Dyer", "Mcclure", "Blackwell", "Mercado", "Tanner", "Eaton", "Clay", "Barron", "Beasley", "Oneal", "Preston", "Small", "Wu", "Zamora", "Macdonald", "Vance", "Snow", "Mcclain", "Stafford", "Orozco", "Barry", "English", "Shannon", "Kline", "Jacobson", "Woodard", "Huang", "Kemp", "Mosley", "Prince", "Merritt", "Hurst", "Villanueva", "Roach", "Nolan", "Lam", "Yoder", "Mccullough", "Lester", "Santana", "Valenzuela", "Winters", "Barrera", "Leach", "Orr", "Berger", "Mckee", "Strong", "Conway", "Stein", "Whitehead", "Bullock", "Escobar", "Knox", "Meadows", "Solomon", "Velez", "Odonnell", "Kerr", "Stout", "Blankenship", "Browning", "Kent", "Lozano", "Bartlett", "Pruitt", "Buck", "Barr", "Gaines", "Durham", "Gentry", "Mcintyre", "Sloan", "Melendez", "Rocha", "Herman", "Sexton", "Moon", "Hendricks", "Rangel", "Stark", "Lowery", "Hardin", "Hull", "Sellers", "Ellison", "Calhoun", "Gillespie", "Mora", "Knapp", "Mccall", "Morse", "Dorsey", "Weeks", "Nielsen", "Livingston", "Leblanc", "Mclean", "Bradshaw", "Glass", "Middleton", "Buckley", "Schaefer", "Frost", "Howe", "House", "Mcintosh", "Ho", "Pennington", "Reilly", "Hebert", "Mcfarland", "Hickman", "Noble", "Spears", "Conrad", "Arias", "Galvan", "Velazquez", "Huynh", "Frederick", "Randolph", "Cantu", "Fitzpatrick", "Mahoney", "Peck", "Villa", "Michael", "Donovan", "Mcconnell", "Walls", "Boyle", "Mayer", "Zuniga", "Giles", "Pineda", "Pace", "Hurley", "Mays", "Mcmillan", "Crosby", "Ayers", "Case", "Bentley", "Shepard", "Everett", "Pugh", "David", "Mcmahon", "Dunlap", "Bender", "Hahn", "Harding", "Acevedo", "Raymond", "Blackburn", "Duffy", "Landry", "Dougherty", "Bautista", "Shah", "Potts", "Arroyo", "Valentine", "Meza", "Gould", "Vaughan", "Fry", "Rush", "Avery", "Herring", "Dodson", "Clements", "Sampson", "Tapia", "Bean", "Lynn", "Crane", "Farley", "Cisneros", "Benton", "Ashley", "Mckay", "Finley", "Best", "Blevins", "Friedman", "Moses", "Sosa", "Blanchard", "Huber", "Frye", "Krueger", "Bernard", "Rosario", "Rubio", "Mullen", "Benjamin", "Haley", "Chung", "Moyer", "Choi", "Horne", "Yu", "Woodward", "Ali", "Nixon", "Hayden", "Rivers", "Estes", "Mccarty", "Richmond", "Stuart", "Maynard", "Brandt", "Oconnell", "Hanna", "Sanford", "Sheppard", "Church", "Burch", "Levy", "Rasmussen", "Coffey", "Ponce", "Faulkner", "Donaldson", "Schmitt", "Novak", "Costa", "Montes", "Booker", "Cordova", "Waller", "Arellano", "Maddox", "Mata", "Bonilla", "Stanton", "Compton", "Kaufman", "Dudley", "Mcpherson", "Beltran", "Dickson", "Mccann", "Villegas", "Proctor", "Hester", "Cantrell", "Daugherty", "Cherry", "Bray", "Davila", "Rowland", "Levine", "Madden", "Spence", "Good", "Irwin", "Werner", "Krause", "Petty", "Whitney", "Baird", "Hooper", "Pollard", "Zavala", "Jarvis", "Holden", "Haas", "Hendrix", "Mcgrath", "Bird", "Lucero", "Terrell", "Riggs", "Joyce", "Mercer", "Rollins", "Galloway", "Duke", "Odom", "Andersen", "Downs", "Hatfield", "Benitez", "Archer", "Huerta", "Travis", "Mcneil", "Hinton", "Zhang", "Hays", "Mayo", "Fritz", "Branch", "Mooney", "Ewing", "Ritter", "Esparza", "Frey", "Braun", "Gay", "Riddle", "Haney", "Kaiser", "Holder", "Chaney", "Mcknight", "Gamble", "Vang", "Cooley", "Carney", "Cowan", "Forbes", "Ferrell", "Davies", "Barajas", "Shea", "Osborn", "Bright", "Cuevas", "Bolton", "Murillo", "Lutz", "Duarte", "Kidd", "Key", "Cooke",
};
const int num_entries_name1_list = sizeof(name1_list) / sizeof(name1_list[0]);

bool file_exists(const char *path)
{
    struct stat s;
    return stat(path, &s) == 0;
}

/*
 * Read a whole file into a new buffer. The buffer gets 1 extra zero byte at
 * the end, so the content of a text file can be used as a C string.
 *
 * return: the buffer (the caller has to free it), or NULL on any error
 */
static uint8_t *read_whole_file(const char *path, size_t *size_out)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
    {
        return NULL;
    }

    long file_size = -1;
    if (fseek(f, 0, SEEK_END) == 0)
    {
        file_size = ftell(f);
    }

    uint8_t *data = NULL;
    if ((file_size > 0) && (file_size <= MAX_READ_FILE_SIZE) && (fseek(f, 0, SEEK_SET) == 0))
    {
        data = calloc(1, (size_t)file_size + 1);
        if ((data != NULL) && (fread(data, (size_t)file_size, 1, f) != 1))
        {
            free(data);
            data = NULL;
        }
    }
    fclose(f);

    if (data != NULL)
    {
        *size_out = (size_t)file_size;
    }
    return data;
}

static uint32_t timestamp_now()
{
    return (uint32_t)time(NULL);
}

void openLogFile()
{
// gcc parameter -DUNIQLOGFILE for logging to standardout = console
#ifdef UNIQLOGFILE
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    tm = *localtime_r(&tv.tv_sec, &tm);
    const int length = 39; // = length of "ToxProxy_0000-00-00_0000-00,000000.log" + 1 for \0 terminator
    char *uniq_log_filename = calloc(1, length);
    snprintf(uniq_log_filename, length, "ToxProxy_%04d-%02d-%02d_%02d%02d-%02d,%06ld.log", tm.tm_year + 1900, tm.tm_mon + 1,
             tm.tm_mday, tm.tm_hour,
             tm.tm_min, tm.tm_sec, tv.tv_usec);
    logfile = fopen(uniq_log_filename, "wb");
    free(uniq_log_filename);
#else
    logfile = fopen(log_filename, "wb");
#endif

    if (!logfile)
    {
        printf("Could not write to logfile directory\n");
        exit(-2);
    }

    setvbuf(logfile, NULL, _IOLBF,
            0); // Line buffered, (default is fully buffered) so every logline is instantly visible (and doesn't vanish in a crash situation)
}

#ifdef __MINGW32__
#define dbg2(ignore, ...) do { \
    printf(__VA_ARGS__); \
    printf("\n"); \
} while(0)
#define dbg(...) dbg2(__VA_ARGS__)
#else
void dbg(int level, const char *msg, ...)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    // HINT: localtime() is not safe when 2 threads write log lines at the same time
    const time_t now_sec = tv.tv_sec;
    struct tm tm;
    CLEAR(tm);
    localtime_r(&now_sec, &tm);

    if (msg == NULL || strlen(msg) < 1) {
        // log message is NULL or msg length is 0 or negative
        msg = empty_log_message;
    }

    // 2019-08-03 17:01:04.440494 --> 4+1+2+1+2+1+2+1+2+1+2+1+6 = 26 ; [I] --> 5 ; + msg + \n
    // char buffer[26 + 5 + strlen(msg) + 1]; // = "0000-00-00 00:00:00.000000 [_] msg\n" -- removed extra trailing \0\0.
    const size_t len = 26 + 5 + strlen(msg) + 2;
    char *buffer = calloc(1, len);
    if (buffer == NULL)
    {
        return;
    }
    snprintf(buffer, len, "%04d-%02d-%02d %02d:%02d:%02d.%06ld [_] %s\n", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec, (long)tv.tv_usec, msg);

    switch (level) {
        case LOGLEVEL_ERROR:
            buffer[28] = 'E';
            break;

        case LOGLEVEL_WARN:
            buffer[28] = 'W';
            break;

        case LOGLEVEL_INFO:
            buffer[28] = 'I';
            break;

        default:
            if (level > 2) {
                buffer[28] = 'D';
            } else {
                buffer[28] = '?';
            }

            break;
    }

    if (level <= CURRENT_LOG_LEVEL)
    {
        va_list ap;

// gcc parameter -DLOG2STDOUT for logging to standardout = console
#ifdef LOG2STDOUT
        va_start(ap, msg);
        vprintf(buffer, ap);
        va_end(ap);
#endif

        if (logfile) {
            va_start(ap, msg);
            vfprintf(logfile, buffer, ap);
            va_end(ap);
        }
    }

    free(buffer);
}
#endif

void tox_log_cb__custom(Tox *UNUSED(tox), TOX_LOG_LEVEL level, const char *file, uint32_t line, const char *func,
                        const char *message, void *UNUSED(user_data))
{
    int log_level = LOGLEVEL_DEBUG;
    if (level == TOX_LOG_LEVEL_TRACE) {log_level = LOGLEVEL_DEBUG;}
    if (level == TOX_LOG_LEVEL_DEBUG) {log_level = LOGLEVEL_DEBUG;}
    if (level == TOX_LOG_LEVEL_INFO) {log_level = LOGLEVEL_INFO;}
    if (level == TOX_LOG_LEVEL_WARNING) {log_level = LOGLEVEL_WARN;}
    if (level == TOX_LOG_LEVEL_ERROR) {log_level = LOGLEVEL_ERROR;}
    dbg(log_level, "ToxCore LogMsg: [%d] %s:%d - %s:%s", (int) level, file, (int) line, func, message);
}

// gives a counter value that increaes every millisecond
static uint64_t current_time_monotonic_app()
{
    uint64_t time = 0;
    struct timespec clock_mono;
    clock_gettime(CLOCK_MONOTONIC, &clock_mono);
    time = 1000ULL * clock_mono.tv_sec + (clock_mono.tv_nsec / 1000000ULL);
    return time;
}

static void shutdown_db()
{
    dbg(LOGLEVEL_INFO, "shutting down db");
    OrmaDatabase_shutdown(o);
    dbg(LOGLEVEL_INFO, "shutting db DONE");
}

void my_custom_schema_upgrade_callback(uint32_t old_version, uint32_t new_version)
{
    printf("STUB: schema upgrade from %d to %d\n", old_version, new_version);
    if (new_version == 1)
    {
        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Group\" ("
        "      \"groupid\" TEXT,    "
        "      \"is_silent\" BOOLEAN,    "
        "      \"last_update_timestamp\" INTEGER,    "
        "      PRIMARY KEY(\"groupid\")    "
        "    );    "
        ;
        dbg(LOGLEVEL_INFO, "creating table: Group");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Friend\" ("
        "      \"pubkey\" TEXT,    "
        "      \"is_master\" BOOLEAN,    "
        "      \"is_silent\" BOOLEAN,    "
        "      \"last_update_timestamp\" INTEGER,    "
        "      PRIMARY KEY(\"pubkey\")    "
        "    );    "
        ;
        dbg(LOGLEVEL_INFO, "creating table: Friend");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Lov\" ("
        "      \"key\" TEXT,    "
        "      \"value\" TEXT,    "
        "      PRIMARY KEY(\"key\")    "
        "    );    "
        ;
        dbg(LOGLEVEL_INFO, "creating table: Lov");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Message\" ("
        "  \"id\" INTEGER,"
        "  \"pubkey\" TEXT,"
        "  \"datahex\" TEXT,"
        "  \"wrappeddatahex\" TEXT,"
        "  \"message_id\" INTEGER,"
        "  \"timstamp_recv\" INTEGER,"
        "  \"message_hashid\" TEXT,"
        "  \"message_sync_hashid\" TEXT,"
        "  \"mtype\" INTEGER,"
        "  PRIMARY KEY(\"id\" AUTOINCREMENT)"
        ");"
        ;
        dbg(LOGLEVEL_INFO, "creating table: Message");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Group_message\" ("
        "  \"id\" INTEGER,"
        "  \"groupid\" TEXT,"
        "  \"peerpubkey\" TEXT,"
        "  \"datahex\" TEXT,"
        "  \"wrappeddatahex\" TEXT,"
        "  \"message_id\" INTEGER,"
        "  \"timstamp_recv\" INTEGER,"
        "  \"message_hashid\" TEXT,"
        "  \"message_sync_hashid\" TEXT,"
        "  \"mtype\" INTEGER,"
        "  PRIMARY KEY(\"id\" AUTOINCREMENT)"
        ");"
        ;
        dbg(LOGLEVEL_INFO, "creating table: Group_message");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        {
        char *sql2 = "CREATE TABLE IF NOT EXISTS \"Self\" ("
        "  \"toxid\" TEXT,"
        "  \"master_pubkey\" TEXT,"
        "  PRIMARY KEY(\"toxid\")"
        ");"
        ;
        dbg(LOGLEVEL_INFO, "creating table: Self");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

        /* done already above */
        /* done already above */
        /* done already above */
        // -- update 0001 --
        /*
        {
        char *sql2 = "ALTER TABLE \"Friend\" ADD COLUMN last_update_timestamp INTEGER;";
        dbg(LOGLEVEL_INFO, "alter table: Friend");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

        {
        char *sql2 = "ALTER TABLE \"Group\" ADD COLUMN last_update_timestamp INTEGER;";
        dbg(LOGLEVEL_INFO, "alter table: Group");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        */
        // done already above
        // done already above
        // done already above

        // =================================================================================
        {
        char *sql2 = "INSERT into \"Lov\" (key, value) values ('db_version', '1')";
        dbg(LOGLEVEL_INFO, "db version: 1");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        {
        char *sql2 = "update \"Lov\" set value='1' where key='db_version'";
        dbg(LOGLEVEL_INFO, "db version: 1");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
        // =================================================================================
        // -- update 0001 --


        {
        char *sql2 = ""
        "CREATE INDEX IF NOT EXISTS \"index_last_update_timestamp_on_Friend\" ON Friend (last_update_timestamp);"
        "CREATE INDEX IF NOT EXISTS \"index_timstamp_recv_on_Message\" ON Message (timstamp_recv);"
        "CREATE INDEX IF NOT EXISTS \"index_timstamp_recv_on_Group_message\" ON Group_message (timstamp_recv);"
        "CREATE INDEX IF NOT EXISTS \"index_message_hashid_on_Message\" ON Message (message_hashid);"
        "CREATE INDEX IF NOT EXISTS \"index_message_hashid_on_Group_message\" ON Group_message (message_hashid);"
        "CREATE INDEX IF NOT EXISTS \"index_last_update_timestamp_on_Group\" ON \"Group\" (last_update_timestamp);"
        ;
        dbg(LOGLEVEL_INFO, "creating indexes");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
    }
    else if (new_version == 2)
    {
        {
        char *sql2 = ""
        "ALTER TABLE \"Group\" ADD COLUMN missed_sync_count INTEGER DEFAULT '0';"
        "ALTER TABLE \"Group\" ADD COLUMN sync_seen INTEGER DEFAULT '0';"
        ;
        dbg(LOGLEVEL_INFO, "alter table: Group");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

        {
        char *sql2 = "update \"Lov\" set value='2' where key='db_version'";
        dbg(LOGLEVEL_INFO, "db version: 2");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }
    }
    else if (new_version == 3)
    {
        {
        char *sql2 = ""
        "ALTER TABLE \"Friend\" ADD COLUMN missed_sync_count INTEGER DEFAULT '0';"
        "ALTER TABLE \"Friend\" ADD COLUMN sync_seen INTEGER DEFAULT '0';"
        ;
        dbg(LOGLEVEL_INFO, "alter table: Friend");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

        {
        char *sql2 = "update \"Lov\" set value='3' where key='db_version'";
        dbg(LOGLEVEL_INFO, "db version: 3");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
        }

    }
}

static void create_db()
{
    dbg(LOGLEVEL_INFO, "CSORMA version: %s", csorma_get_version());
    dbg(LOGLEVEL_INFO, "CSORMA SQLite version: %s", csorma_get_sqlite_version());
    const char *db_dir = save_dir;
    const char *db_filename = dbfilename;
    o = OrmaDatabase_init((uint8_t*)db_dir, strlen(db_dir), (uint8_t*)db_filename, strlen(db_filename));

    OrmaDatabase_set_schema_upgrade_callback(my_custom_schema_upgrade_callback);
    OrmaDatabase_do_schema_upgrade(o, ORMA_TARGET_DB_SCHEMA);
}

static void update_all_friends_sync_seen_zero_in_db()
{
    Friend *f = orma_updateFriend(o->db);
    int64_t affected_rows = f->sync_seenSet(f, (int32_t)0)->execute(f);
    dbg(LOGLEVEL_INFO,"update_all_friends_sync_seen_zero_in_db: affected rows: %d", (int)affected_rows);
}

static void update_friend_sync_seen_in_db(const char *pubkeyhex, const uint32_t len)
{
    Friend *f = orma_updateFriend(o->db);
    int64_t affected_rows = f->sync_seenSet(f, (int32_t)1)->
        pubkeyEq(f, csc(pubkeyhex, len))->execute(f);
    dbg(LOGLEVEL_INFO,"update_friend_sync_seen_in_db: affected rows: %d", (int)affected_rows);
}

void db_mark_friend_as_seen(const char *pubkeyhex)
{
    // Mark the friend as present in this specific sync session
    update_friend_sync_seen_in_db(pubkeyhex, tox_public_key_hex_size_without_null_termin);
}

static void add_group_to_db(const char *groupidhex, const uint32_t len)
{
    Group *g = orma_new_Group(o->db);
    g->groupid = csc(groupidhex, len);
    g->is_silent = false;
    g->last_update_timestamp = timestamp_now();
    int64_t inserted_id = orma_insertIntoGroup(g);
    if (inserted_id > -1)
    {
        dbg(LOGLEVEL_INFO, "added group to db, inserted id: %lld", (long long)inserted_id);
    }
    orma_free_Group(g);
}

static void update_all_groups_sync_seen_zero_in_db()
{
    Group *g = orma_updateGroup(o->db);
    int64_t affected_rows3 = g->sync_seenSet(g, (int32_t)0)->execute(g);
    dbg(LOGLEVEL_INFO,"update_all_groups_sync_seen_zero_in_db: affected rows: %d", (int)affected_rows3);
}

static void update_group_sync_seen_in_db(const char *groupidhex, const uint32_t len)
{
    Group *g = orma_updateGroup(o->db);
    int64_t affected_rows3 = g->sync_seenSet(g, (int32_t)1)->
        groupidEq(g, csc(groupidhex, len))->execute(g);
    dbg(LOGLEVEL_INFO,"update_group_sync_seen_in_db: affected rows: %d", (int)affected_rows3);
}

static void update_group_timestamp_in_db(const char *groupidhex, const uint32_t len, const uint32_t ts)
{
    Group *g = orma_updateGroup(o->db);
    int64_t affected_rows3 = g->last_update_timestampSet(g, (int64_t)ts)->
        groupidEq(g, csc(groupidhex, len))->execute(g);
    dbg(LOGLEVEL_DEBUG,"update_group_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void default_group_timestamp_in_db()
{
    Group *g = orma_updateGroup(o->db);
    int64_t affected_rows3 = g->last_update_timestampSet(g, (int64_t)1)->
        last_update_timestampIsNull(g)->execute(g);
    dbg(LOGLEVEL_INFO,"default_group_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void add_friend_to_db(const char *pubkeyhex, const uint32_t len, const bool is_master)
{
    Friend *f = orma_new_Friend(o->db);
    f->pubkey = csc(pubkeyhex, len);
    f->is_master = is_master;
    f->is_silent = false;
    f->last_update_timestamp = timestamp_now();
    int64_t inserted_id = orma_insertIntoFriend(f);
    if (inserted_id > -1)
    {
        dbg(LOGLEVEL_INFO, "added friend to db, inserted id: %lld", (long long)inserted_id);
    }
    orma_free_Friend(f);
}

static void update_friend_timestamp_in_db(const char *pubkeyhex, const uint32_t len, const uint32_t ts)
{
    Friend *f = orma_updateFriend(o->db);
    int64_t affected_rows3 = f->last_update_timestampSet(f, (int64_t)ts)->
        pubkeyEq(f, csc(pubkeyhex, len))->execute(f);
    dbg(LOGLEVEL_DEBUG, "update_friend_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void default_friends_timestamp_in_db()
{
    Friend *f = orma_updateFriend(o->db);
    int64_t affected_rows3 = f->last_update_timestampSet(f, (int64_t)1)->
        last_update_timestampIsNull(f)->execute(f);
    dbg(LOGLEVEL_INFO, "default_friends_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

size_t xnet_pack_u16(uint8_t *bytes, uint16_t v)
{
    bytes[0] = (v >> 8) & 0xff;
    bytes[1] = v & 0xff;
    return sizeof(v);
}

size_t xnet_pack_u32(uint8_t *bytes, uint32_t v)
{
    uint8_t *p = bytes;
    p += xnet_pack_u16(p, (v >> 16) & 0xffff);
    p += xnet_pack_u16(p, v & 0xffff);
    return p - bytes;
}

time_t get_unix_time(void)
{
    return time(NULL);
}

void usleep_usec(uint64_t usec)
{
    struct timespec ts;
    ts.tv_sec = usec / 1000000;
    ts.tv_nsec = (usec % 1000000) * 1000;
    nanosleep(&ts, NULL);
}

void bin2upHex(const uint8_t *bin, uint32_t bin_size, char *hex, uint32_t hex_size)
{
    sodium_bin2hex(hex, hex_size, bin, bin_size);

    for (size_t i = 0; i < hex_size - 1; i++) {
        hex[i] = toupper(hex[i]);
    }
}

int hex_string_to_bin(const char *hex_string, size_t hex_len, char *output, size_t output_size)
{
    if (output_size == 0 || hex_len != output_size * 2) {
        return -1;
    }

    for (size_t i = 0; i < output_size; ++i) {
        sscanf(hex_string, "%2hhx", (unsigned char *) &output[i]);
        hex_string += 2;
    }

    return 0;
}

unsigned int char_to_int(char c)
{
    if (c >= '0' && c <= '9') {
        return (uint8_t)c - '0';
    }

    if (c >= 'A' && c <= 'F') {
        return 10 + (uint8_t)c - 'A';
    }

    if (c >= 'a' && c <= 'f') {
        return 10 + (uint8_t)c - 'a';
    }

    return -1;
}

void on_start()
{
    char *cmd_str = calloc(1, 1000);
    snprintf(cmd_str, 999, "%s", shell_cmd__onstart);

    if (system(cmd_str)) {}

    free(cmd_str);
}

void on_online()
{
    char *cmd_str = calloc(1, 1000);
    snprintf(cmd_str, 999, "%s", shell_cmd__ononline);

    if (system(cmd_str)) {}

    free(cmd_str);
}

void on_offline()
{
    char *cmd_str = calloc(1, 1000);
    snprintf(cmd_str, 999, "%s", shell_cmd__onoffline);

    if (system(cmd_str)) {}

    free(cmd_str);

    // if we go offline, immediately bootstrap again. maybe we can go online faster
    // set last online timestamp into the past
    uint32_t my_last_online_ts_ = (uint32_t)get_unix_time();

    if (my_last_online_ts_ > (BOOTSTRAP_AFTER_OFFLINE_SECS * 1000)) {
        // give 2 seconds to go online by itself, otherwise we bootstrap again
        my_last_online_ts = my_last_online_ts_ - ((BOOTSTRAP_AFTER_OFFLINE_SECS - 2) * 1000);
    }
}

void killSwitch() __attribute__((noreturn));

void killSwitch()
{
    dbg(LOGLEVEL_DEBUG, "got killSwitch command, deleting all data");
    unlink(savedata_filename);
    dbg(LOGLEVEL_WARN, "todo implement deleting messages");
    tox_loop_running = 0;
    exit(0);
}

void sigint_handler(int signo)
{
    if (signo == SIGINT) {
        fprintf(stderr, "received SIGINT, pid=%d\n", getpid());
        tox_loop_running = 0;
    }
}

/*
 * Write a buffer into a file.
 *
 * return: true if every byte was written
 */
static bool write_whole_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
    {
        return false;
    }

    bool ok = (fwrite(data, size, 1, f) == 1);
    if (fclose(f) != 0)
    {
        ok = false;
    }
    return ok;
}

void updateToxSavedata(const Tox *tox)
{
    size_t size = tox_get_savedata_size(tox);
    uint8_t *savedata = calloc(1, size);
    if (savedata == NULL)
    {
        dbg(LOGLEVEL_ERROR, "no memory to write the savedata file");
        return;
    }
    tox_get_savedata(tox, savedata);

#ifdef WIN32
    // WARNING: for some reason rename() does not work on some windows systems
    // !! now we are direclty writing into the savefile. which can cause problems on crash or multithreaded use !!
    bool ok = write_whole_file(savedata_filename, savedata, size);
#else
    // HINT: only a completely written file replaces the old savedata
    bool ok = write_whole_file(savedata_tmp_filename, savedata, size);
    if (ok)
    {
        ok = (rename(savedata_tmp_filename, savedata_filename) == 0);
    }
#endif
    if (!ok)
    {
        dbg(LOGLEVEL_ERROR, "could not write savedata file %s", savedata_filename);
    }
    free(savedata);
}

uint8_t *get_friend_name(Tox *tox, uint32_t friend_number)
{
    TOX_ERR_FRIEND_QUERY error;
    int name_size = tox_friend_get_name_size(tox, friend_number, &error);
    if (name_size > 0)
    {
        uint8_t *f_name = calloc(1, name_size + 1);
        if (f_name)
        {
            bool res = tox_friend_get_name(tox, friend_number, f_name, &error);
            if (res == true)
            {
                return f_name;
            }
            free(f_name);
        }
    }

    return NULL;
}

Tox *openTox()
{
    Tox *tox = NULL;

    struct Tox_Options options;

    tox_options_default(&options);

    // ----- set options ------
    options.ipv6_enabled = true;
    options.local_discovery_enabled = true;
    options.hole_punching_enabled = true;
    options.udp_enabled = true;
    options.tcp_port = 0; // disable tcp relay function!
    // ----- set options ------

    if (use_tor == 0)
    {
        options.udp_enabled = true; // UDP mode
        dbg(LOGLEVEL_INFO, "setting UDP mode");
    }
    else
    {
        options.udp_enabled = false; // TCP mode
        dbg(LOGLEVEL_INFO, "setting TCP mode");
    }

    if (use_tor == 1)
    {
        dbg(LOGLEVEL_INFO, "setting Tor Relay mode");
        options.udp_enabled = false; // TCP mode
        dbg(LOGLEVEL_INFO, "setting TCP mode");
        const char *proxy_host = "127.0.0.1";
        dbg(LOGLEVEL_INFO, "setting proxy_host %s", proxy_host);
        uint16_t proxy_port = PROXY_PORT_TOR_DEFAULT;
        dbg(LOGLEVEL_INFO, "setting proxy_port %d", (int)proxy_port);
        options.proxy_type = TOX_PROXY_TYPE_SOCKS5;
        options.proxy_host = proxy_host;
        options.proxy_port = proxy_port;
    }
    else
    {
        options.proxy_type = TOX_PROXY_TYPE_NONE;
    }

    // set our own handler for c-toxcore logging messages!!
    options.log_callback = tox_log_cb__custom;

    uint8_t *savedata = NULL;

    if (file_exists(savedata_filename))
    {
        size_t savedata_size = 0;
        savedata = read_whole_file(savedata_filename, &savedata_size);
        if (savedata == NULL)
        {
            // HINT: do not go on without the savedata. that would create a new ToxID and later overwrite the file
            dbg(LOGLEVEL_ERROR, "could not read savedata file %s", savedata_filename);
            return NULL;
        }

        options.savedata_type = TOX_SAVEDATA_TYPE_TOX_SAVE;
        options.savedata_data = savedata;
        options.savedata_length = savedata_size;
    }

#ifdef TOX_HAVE_TOXUTIL
    tox = tox_utils_new(&options, NULL);
#else
    tox = tox_new(&options, NULL);
#endif

    free(savedata);
    return tox;
}

void shuffle(int *array, size_t n)
{
#ifndef __MINGW32__
    struct timeval tv;
    gettimeofday(&tv, NULL);
    int usec = tv.tv_usec;
    srand48(usec);

    if (n > 1) {
        size_t i;

        for (i = n - 1; i > 0; i--) {
            size_t j = (unsigned int)(drand48() * (i + 1));
            int t = array[j];
            array[j] = array[i];
            array[i] = t;
        }
    }
#endif
}

void bootstap_nodes(Tox *tox, DHT_node nodes[], int number_of_nodes, int add_as_tcp_relay)
{
    int random_order_nodenums[number_of_nodes];

    for (size_t j = 0; (int)j < (int)number_of_nodes; j++) {
        random_order_nodenums[j] = (int)j;
    }

    shuffle(random_order_nodenums, number_of_nodes);

    for (size_t j = 0; (int)j < (int)number_of_nodes; j++) {
        size_t i = (size_t)random_order_nodenums[j];
        bool res = sodium_hex2bin(nodes[i].key_bin, sizeof(nodes[i].key_bin),
                                  nodes[i].key_hex, sizeof(nodes[i].key_hex) - 1, NULL, NULL, NULL);
        dbg(LOGLEVEL_DEBUG, "bootstap_nodes - sodium_hex2bin:res=%d", res);

        TOX_ERR_BOOTSTRAP error;
        res = tox_bootstrap(tox, nodes[i].ip, nodes[i].port, nodes[i].key_bin, &error);

        if (res != true) {
            if (error == TOX_ERR_BOOTSTRAP_OK) {
              dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d [FALSE]res=TOX_ERR_BOOTSTRAP_OK", nodes[i].ip, nodes[i].port);
            } else if (error == TOX_ERR_BOOTSTRAP_NULL) {
              dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d [FALSE]res=TOX_ERR_BOOTSTRAP_NULL", nodes[i].ip, nodes[i].port);
            } else if (error == TOX_ERR_BOOTSTRAP_BAD_HOST) {
              dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d [FALSE]res=TOX_ERR_BOOTSTRAP_BAD_HOST", nodes[i].ip, nodes[i].port);
            } else if (error == TOX_ERR_BOOTSTRAP_BAD_PORT) {
              dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d [FALSE]res=TOX_ERR_BOOTSTRAP_BAD_PORT", nodes[i].ip, nodes[i].port);
            }
        } else {
          dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d [TRUE] res=%d", nodes[i].ip, nodes[i].port, res);
        }

        if (add_as_tcp_relay == 1) {
            TOX_ERR_BOOTSTRAP error;
            res = tox_add_tcp_relay(tox, nodes[i].ip, nodes[i].port, nodes[i].key_bin, &error); // use also as TCP relay

            if (res != true) {
                if (error == TOX_ERR_BOOTSTRAP_OK) {
                  dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d [FALSE] res=TOX_ERR_BOOTSTRAP_OK", nodes[i].ip, nodes[i].port);
                } else if (error == TOX_ERR_BOOTSTRAP_NULL) {
                  dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d [FALSE] res=TOX_ERR_BOOTSTRAP_NULL", nodes[i].ip, nodes[i].port);
                } else if (error == TOX_ERR_BOOTSTRAP_BAD_HOST) {
                  dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d [FALSE] res=TOX_ERR_BOOTSTRAP_BAD_HOST", nodes[i].ip, nodes[i].port);
                } else if (error == TOX_ERR_BOOTSTRAP_BAD_PORT) {
                  dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d [FALSE] res=TOX_ERR_BOOTSTRAP_BAD_PORT", nodes[i].ip, nodes[i].port);
                }
            } else {
              dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d [TRUE] res=%d", nodes[i].ip, nodes[i].port, res);
            }
        } else {
            dbg(LOGLEVEL_DEBUG, "Not adding any TCP relays");
        }
    }
}

void bootstrap(Tox *tox)
{
    // use these nodes as bootstrap nodes
    DHT_node nodes_bootstrap_nodes[] =
    {

        {"144.217.167.73"                           ,    33445, "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C", {0}},
        {"tox.abilinski.com"                        ,    33445, "10C00EB250C3233E343E2AEBA07115A5C28920E9C8D29492F6D00B29049EDC7E", {0}},
        {"tox.kurnevsky.net"                        ,    33445, "82EF82BA33445A1F91A7DB27189ECFC0C013E06E3DA71F588ED692BED625EC23", {0}},
        {"2a03:b0c0:0:1010::4c:5001"                ,    33445, "82EF82BA33445A1F91A7DB27189ECFC0C013E06E3DA71F588ED692BED625EC23", {0}},
        {"205.185.115.131"                          ,    53   , "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68", {0}},
        {"tox1.mf-net.eu"                           ,    33445, "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"2a01:4f8:c2c:89f7::1"                     ,    33445, "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"tox4.plastiras.org"                       ,    33445, "836D1DA2BE12FE0E669334E437BE3FB02806F1528C2B2782113E0910C7711409", {0}},
        {"188.225.9.167"                            ,    33445, "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"209:dead:ded:4991:49f3:b6c0:9869:3019"    ,    33445, "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"3.0.24.15"                                ,    33445, "E20ABCF38CDBFFD7D04B29C956B33F7B27A3BB7AF0618101617B036E4AEA402D", {0}},
        {"tox3.plastiras.org"                       ,    33445, "4B031C96673B6FF123269FF18F2847E1909A8A04642BBECD0189AC8AEEADAF64", {0}},
        {"2a02:587:4c0d:3e8c:2edc:1bfb:ccb6:7e38"   ,    33445, "4B031C96673B6FF123269FF18F2847E1909A8A04642BBECD0189AC8AEEADAF64", {0}},
        {"104.225.141.59"                           ,    43334, "933BA20B2E258B4C0D475B6DECE90C7E827FE83EFA9655414E7841251B19A72C", {0}},
        {"139.162.110.188"                          ,    33445, "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"2400:8902::f03c:93ff:fe69:bf77"           ,    33445, "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"tox2.mf-net.eu"                           ,    33445, "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"2a01:4f8:c012:cb9::"                      ,    33445, "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"172.105.109.31"                           ,    33445, "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C", {0}},
        {"2600:3c04::f03c:92ff:fe30:5df"            ,    33445, "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C", {0}},
        {"91.146.66.26"                             ,    33445, "B5E7DAC610DBDE55F359C7F8690B294C8E4FCEC4385DE9525DBFA5523EAD9D53", {0}},
        {"tox2.plastiras.org"                       ,    33445, "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"2605:6400:30:ea2a:cef4:520c:f4ad:923b"    ,    33445, "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"172.104.215.182"                          ,    33445, "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"2600:3c03::f03c:93ff:fe7f:6096"           ,    33445, "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"tox.initramfs.io"                         ,    33445, "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"2001:b011:4006:9e54::b"                   ,    33445, "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"tox.plastiras.org"                        ,    33445, "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"2605:6400:30:f7f4:c24:f413:e44d:a91f"     ,    33445, "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"188.214.122.30"                           ,    33445, "2A9F7A620581D5D1B09B004624559211C5ED3D1D712E8066ACDB0896A7335705", {0}},
        {"62.183.96.32"                             ,    33445, "52BD37D53357701CB9C69ABA81E7741C5F14105523C89153A770D73F434AC473", {0}},
        {"141.11.229.155"                           ,    33445, "1FD96DF8DCAC4A95C117B460F23EB740C8FBA60DE89BE7B45136790B8E3D4B63", {0}},
        {"43.198.227.166"                           ,    33445, "AD13AB0D434BCE6C83FE2649237183964AE3341D0AFB3BE1694B18505E4E135E", {0}},
        {"95.181.230.108"                           ,    33445, "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},
        {"2a03:c980:db:5d::"                        ,    33445, "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},

    };


    // ================
    // ================

    // use these nodes as tcp-relays
    DHT_node nodes_tcp_relays[] =
    {

        {"144.217.167.73"                           ,    3389 , "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C", {0}},
        {"144.217.167.73"                           ,    33445, "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C", {0}},
        {"tox.abilinski.com"                        ,    33445, "10C00EB250C3233E343E2AEBA07115A5C28920E9C8D29492F6D00B29049EDC7E", {0}},
        {"205.185.115.131"                          ,    53   , "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68", {0}},
        {"205.185.115.131"                          ,    3389 , "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68", {0}},
        {"205.185.115.131"                          ,    33445, "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68", {0}},
        {"205.185.115.131"                          ,    443  , "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68", {0}},
        {"tox1.mf-net.eu"                           ,    33445, "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"2a01:4f8:c2c:89f7::1"                     ,    33445, "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"tox1.mf-net.eu"                           ,    3389 , "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"2a01:4f8:c2c:89f7::1"                     ,    3389 , "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506", {0}},
        {"tox4.plastiras.org"                       ,    443  , "836D1DA2BE12FE0E669334E437BE3FB02806F1528C2B2782113E0910C7711409", {0}},
        {"tox4.plastiras.org"                       ,    33445, "836D1DA2BE12FE0E669334E437BE3FB02806F1528C2B2782113E0910C7711409", {0}},
        {"tox4.plastiras.org"                       ,    3389 , "836D1DA2BE12FE0E669334E437BE3FB02806F1528C2B2782113E0910C7711409", {0}},
        {"188.225.9.167"                            ,    3389 , "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"209:dead:ded:4991:49f3:b6c0:9869:3019"    ,    3389 , "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"188.225.9.167"                            ,    33445, "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"209:dead:ded:4991:49f3:b6c0:9869:3019"    ,    33445, "1911341A83E02503AB1FD6561BD64AF3A9D6C3F12B5FBB656976B2E678644A67", {0}},
        {"3.0.24.15"                                ,    33445, "E20ABCF38CDBFFD7D04B29C956B33F7B27A3BB7AF0618101617B036E4AEA402D", {0}},
        {"tox3.plastiras.org"                       ,    33445, "4B031C96673B6FF123269FF18F2847E1909A8A04642BBECD0189AC8AEEADAF64", {0}},
        {"2a02:587:4c0d:3e8c:2edc:1bfb:ccb6:7e38"   ,    33445, "4B031C96673B6FF123269FF18F2847E1909A8A04642BBECD0189AC8AEEADAF64", {0}},
        {"104.225.141.59"                           ,    33445, "933BA20B2E258B4C0D475B6DECE90C7E827FE83EFA9655414E7841251B19A72C", {0}},
        {"104.225.141.59"                           ,    3389 , "933BA20B2E258B4C0D475B6DECE90C7E827FE83EFA9655414E7841251B19A72C", {0}},
        {"139.162.110.188"                          ,    443  , "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"2400:8902::f03c:93ff:fe69:bf77"           ,    443  , "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"139.162.110.188"                          ,    33445, "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"2400:8902::f03c:93ff:fe69:bf77"           ,    33445, "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"139.162.110.188"                          ,    3389 , "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"2400:8902::f03c:93ff:fe69:bf77"           ,    3389 , "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55", {0}},
        {"tox2.mf-net.eu"                           ,    33445, "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"2a01:4f8:c012:cb9::"                      ,    33445, "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"tox2.mf-net.eu"                           ,    3389 , "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"2a01:4f8:c012:cb9::"                      ,    3389 , "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F", {0}},
        {"172.105.109.31"                           ,    33445, "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C", {0}},
        {"2600:3c04::f03c:92ff:fe30:5df"            ,    33445, "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C", {0}},
        {"tox2.plastiras.org"                       ,    33445, "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"2605:6400:30:ea2a:cef4:520c:f4ad:923b"    ,    33445, "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"tox2.plastiras.org"                       ,    3389 , "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"2605:6400:30:ea2a:cef4:520c:f4ad:923b"    ,    3389 , "B6626D386BE7E3ACA107B46F48A5C4D522D29281750D44A0CBA6A2721E79C951", {0}},
        {"172.104.215.182"                          ,    33445, "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"2600:3c03::f03c:93ff:fe7f:6096"           ,    33445, "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"172.104.215.182"                          ,    3389 , "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"2600:3c03::f03c:93ff:fe7f:6096"           ,    3389 , "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"172.104.215.182"                          ,    443  , "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"2600:3c03::f03c:93ff:fe7f:6096"           ,    443  , "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239", {0}},
        {"tox.initramfs.io"                         ,    3389 , "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"2001:b011:4006:9e54::b"                   ,    3389 , "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"tox.initramfs.io"                         ,    33445, "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"2001:b011:4006:9e54::b"                   ,    33445, "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25", {0}},
        {"tox.plastiras.org"                        ,    3389 , "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"2605:6400:30:f7f4:c24:f413:e44d:a91f"     ,    3389 , "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"tox.plastiras.org"                        ,    33445, "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"2605:6400:30:f7f4:c24:f413:e44d:a91f"     ,    33445, "8E8B63299B3D520FB377FE5100E65E3322F7AE5B20A0ACED2981769FC5B43725", {0}},
        {"188.214.122.30"                           ,    3389 , "2A9F7A620581D5D1B09B004624559211C5ED3D1D712E8066ACDB0896A7335705", {0}},
        {"188.214.122.30"                           ,    33445, "2A9F7A620581D5D1B09B004624559211C5ED3D1D712E8066ACDB0896A7335705", {0}},
        {"62.183.96.32"                             ,    33445, "52BD37D53357701CB9C69ABA81E7741C5F14105523C89153A770D73F434AC473", {0}},
        {"141.11.229.155"                           ,    33445, "1FD96DF8DCAC4A95C117B460F23EB740C8FBA60DE89BE7B45136790B8E3D4B63", {0}},
        {"141.11.229.155"                           ,    3389 , "1FD96DF8DCAC4A95C117B460F23EB740C8FBA60DE89BE7B45136790B8E3D4B63", {0}},
        {"43.198.227.166"                           ,    3389 , "AD13AB0D434BCE6C83FE2649237183964AE3341D0AFB3BE1694B18505E4E135E", {0}},
        {"43.198.227.166"                           ,    33445, "AD13AB0D434BCE6C83FE2649237183964AE3341D0AFB3BE1694B18505E4E135E", {0}},
        {"95.181.230.108"                           ,    33445, "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},
        {"2a03:c980:db:5d::"                        ,    33445, "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},
        {"95.181.230.108"                           ,    3389 , "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},
        {"2a03:c980:db:5d::"                        ,    3389 , "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A", {0}},
        {"5.19.249.240"                             ,    3389 , "DA98A4C0CD7473A133E115FEA2EBDAEEA2EF4F79FD69325FC070DA4DE4BA3238", {0}},
        {"5.19.249.240"                             ,    38296, "DA98A4C0CD7473A133E115FEA2EBDAEEA2EF4F79FD69325FC070DA4DE4BA3238", {0}},

    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wall"

    // bootstrap nodes
    bootstap_nodes(tox, nodes_bootstrap_nodes, (int)(sizeof(nodes_bootstrap_nodes) / sizeof(DHT_node)), 0);

    // tcp relay nodes
    bootstap_nodes(tox, nodes_tcp_relays, (int)(sizeof(nodes_tcp_relays) / sizeof(DHT_node)), 1);
#pragma GCC diagnostic pop
}

void add_master(const char *public_key_hex)
{
    // mastersql
    Self *s = orma_updateSelf(o->db);
    int64_t affected_rows3 = s->master_pubkeySet(s, csb(public_key_hex))->execute(s);
    if (affected_rows3 < 1)
    {
        dbg(LOGLEVEL_ERROR, "Could not set master pubkey in Self Table");
    }
}

void migrate_legacy_masterfile()
{
    if (!file_exists(legacy_masterpubkey_filename))
    {
        return;
    }

    dbg(LOGLEVEL_INFO, "migrating old legacy master file ...");

    size_t file_size = 0;
    char *legacy_master_pubkey = (char *)read_whole_file(legacy_masterpubkey_filename, &file_size);
    if (legacy_master_pubkey == NULL)
    {
        return;
    }

    // HINT: use only the public key, and nothing after it (like a newline)
    if (file_size > (TOX_PUBLIC_KEY_SIZE * 2))
    {
        legacy_master_pubkey[TOX_PUBLIC_KEY_SIZE * 2] = '\0';
    }

    add_master(legacy_master_pubkey);
    free(legacy_master_pubkey);
    unlink(legacy_masterpubkey_filename);
    dbg(LOGLEVEL_INFO, "migrating old legacy master file ... DONE");
}

void add_token(const char *token_str)
{
    // sqltoken
    Lov *l = orma_updateLov(o->db);
    int64_t affected_rows3 = l->valueSet(l, csb(token_str))->keyEq(l, csb(LOV_KEY_PUSHTOKEN))->execute(l);
    if (affected_rows3 < 1)
    {
        {
        Lov *p = orma_new_Lov(o->db);
        p->key = csb(LOV_KEY_PUSHTOKEN);
        p->value = csb(token_str);
        int64_t inserted_id = orma_insertIntoLov(p);
        if (inserted_id < 0)
        {
            dbg(LOGLEVEL_ERROR, "inserting pushtoken failed");
        }
        else
        {
            dbg(LOGLEVEL_INFO, "inserted pushtoken: %lld %s", (long long)inserted_id, token_str);
        }
        orma_free_Lov(p);
        }
    }
    else
    {
        dbg(LOGLEVEL_INFO, "updated pushtoken: %lld %s", (long long)affected_rows3, token_str);
    }
}

void read_token_from_db()
{
    // sqltoken
    Lov *p = orma_selectFromLov(o->db);
    LovList *pl = p->keyEq(p, csb(LOV_KEY_PUSHTOKEN))->toList(p);
    Lov **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        if ((*pd)->value->l > 2)
        {
            if (NOTIFICATION__device_token)
            {
                free(NOTIFICATION__device_token);
                NOTIFICATION__device_token = NULL;
            }
            // HINT: allocate 1 more byte for a NULL terminator in any case
            NOTIFICATION__device_token = calloc(1, (*pd)->value->l + 1);
            memcpy(NOTIFICATION__device_token, (*pd)->value->s, (*pd)->value->l);
        }
        // HINT: return after frist entry in any case
        orma_free_LovList(pl);
        return;
    }
    orma_free_LovList(pl);
}

static void get_master_pubkey_hex(char *public_key_hex)
{
    if (!public_key_hex)
    {
        return;
    }
    Self *s = orma_selectFromSelf(o->db);
    SelfList *sl = s->toList(s);
    Self **pd = sl->l;
    for(int i=0;i<sl->items;i++)
    {
        const char* mpk = (const char*)(*pd)->master_pubkey->s;
        if ((mpk != NULL) && (strlen(mpk) > 1))
        {
            memcpy(public_key_hex, (*pd)->master_pubkey->s, strlen(mpk));
        }
    }
    orma_free_SelfList(sl);
}

bool is_master(const char *public_key_hex)
{
    // mastersql

    // --------- DEBUG ---------
    // --------- DEBUG ---------
    // --------- DEBUG ---------
    /*
    Self *s = orma_selectFromSelf(o->db);
    SelfList *sl = s->toList(s);
    Self **pd = sl->l;
    for(int i=0;i<sl->items;i++)
    {
        dbg(LOGLEVEL_DEBUG, "masterpubkey: _%s_ compare pk: _%s_", (*pd)->master_pubkey->s, public_key_hex);
    }
    orma_free_SelfList(sl);
     */
    // --------- DEBUG ---------
    // --------- DEBUG ---------
    // --------- DEBUG ---------

    Self *s2 = orma_selectFromSelf(o->db);
    int64_t count = s2->master_pubkeyEq(s2, csb(public_key_hex))->count(s2);
    if (count == 1)
    {
        dbg(LOGLEVEL_DEBUG, "is master %s: YES", public_key_hex);
        return true;
    }

    dbg(LOGLEVEL_DEBUG, "is master %s: no", public_key_hex);
    return false;
}

static int64_t get_master_friend_num(const Tox *tox)
{
    if (tox == NULL)
    {
        return -1;
    }

    if (tox_self_get_friend_list_size(tox) < 1)
    {
        return -2;
    }

    uint8_t master_public_key_bin[tox_public_key_size()];
    uint8_t master_public_key_hex[tox_public_key_size()*2 + 1];
    memset(master_public_key_hex, 0, tox_public_key_size()*2 + 1);
    get_master_pubkey_hex((char *)master_public_key_hex);
    hex_string_to_bin((const char*)master_public_key_hex, tox_public_key_size() * 2, (char *) master_public_key_bin, tox_public_key_size());

    Tox_Err_Friend_By_Public_Key error;
    uint32_t master_friend_num = tox_friend_by_public_key(tox, master_public_key_bin, &error);
    if (error != TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK)
    {
        return -3;
    }

    return (int64_t)master_friend_num;
}

static void check_if_master_is_friend_zero(const Tox *tox)
{
    if (tox_self_get_friend_list_size(tox) > 0)
    {
        // if we have more than zero friends, check that friend 0 is master
        // if not, exit program

        int64_t master_friend_num = get_master_friend_num(tox);

        if (master_friend_num < 0)
        {
            dbg(LOGLEVEL_ERROR, "master friend num not found. STOP NOW");
            // exit now!
            exit(128);
        }

        if (master_friend_num != 0)
        {
            dbg(LOGLEVEL_ERROR, "master friend num != 0 (fn=%d). STOP NOW", (int) master_friend_num);
            // exit now!
            exit(129);
        }
    }
}

static void UNUSED_FUNCTION(leave_old_groups)(Tox *tox)
{
    Group *p = orma_selectFromGroup(o->db);
    GroupList *pl = p->last_update_timestampLt(p, ((int64_t)timestamp_now() - (STALE_TIME_SECS)))->orderBygroupidAsc(p)->toList(p);
    dbg(LOGLEVEL_INFO, "leave_old_groups: pl->items=%lld", (long long)pl->items);
    Group **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        uint8_t public_key_bin[tox_public_key_size()];
        H2B((*pd)->groupid->s, public_key_bin);

        Tox_Err_Group_State_Queries err1;
        uint32_t group_number = tox_group_by_chat_id(tox, public_key_bin, &err1);

        dbg(LOGLEVEL_INFO, "trying to leave old group: %s res=%d gnum=%d", (*pd)->groupid->s, (int)err1, (int)group_number);

        if ((err1 == TOX_ERR_GROUP_STATE_QUERIES_OK) && (group_number != UINT32_MAX))
        {
            // leave old group
            mid_announce_leave(g_mid_state, tox, group_number);
            tox_group_leave(tox, group_number, (const uint8_t *)"", 0, NULL);
            mid_on_group_delete(g_mid_state, tox, group_number);
            dbg(LOGLEVEL_INFO, "leave old group: %s", (*pd)->groupid->s);
            updateToxSavedata(tox);
        }
        pd++;
    }
    orma_free_GroupList(pl);

    {
        Group *p = orma_deleteFromGroup(o->db);
        int64_t affected_rows2 = p->last_update_timestampLt(p, ((int64_t)timestamp_now() - (STALE_TIME_SECS)))->execute(p);
        dbg(LOGLEVEL_INFO, "deleted groups (affected rows): %d", (int)affected_rows2);
    }
}


static void UNUSED_FUNCTION(leave_old_friends)(Tox *tox)
{
    char master_public_key_hex[tox_public_key_size()*2 + 1];
    memset(master_public_key_hex, 0, tox_public_key_size()*2 + 1);
    get_master_pubkey_hex(master_public_key_hex);

    Friend *p = orma_selectFromFriend(o->db);
    FriendList *pl = NULL;
    if (strlen(master_public_key_hex) < 1)
    {
        pl = p->last_update_timestampLt(p, ((int64_t)timestamp_now() - (STALE_TIME_SECS)))
           ->orderBypubkeyAsc(p)->toList(p);
    }
    else
    {
        pl = p->last_update_timestampLt(p, ((int64_t)timestamp_now() - (STALE_TIME_SECS)))
           ->pubkeyNotEq(p, csb(master_public_key_hex))
           ->orderBypubkeyAsc(p)->toList(p);
    }

    dbg(LOGLEVEL_INFO, "leave_old_friends: pl->items=%lld", (long long)pl->items);
    Friend **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        if ((*pd)->pubkey->s != NULL)
        {
            if (!is_master((const char*)(*pd)->pubkey->s))
            {
                uint8_t public_key_bin[tox_public_key_size()];
                H2B((*pd)->pubkey->s, public_key_bin);

                Tox_Err_Friend_By_Public_Key err1;
                uint32_t friend_number = tox_friend_by_public_key(tox, public_key_bin, &err1);

                if ((err1 == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK) && (friend_number != UINT32_MAX))
                {
                    // leave old friend
                    tox_friend_delete(tox, friend_number, NULL);
                    dbg(LOGLEVEL_INFO, "remove old friend: %s", (*pd)->pubkey->s);
                    updateToxSavedata(tox);
                    check_if_master_is_friend_zero(tox);
                }

                if ((*pd)->pubkey->l > 2) // just a sanity check, pubkey hex string should be at least 2 char long
                {
                    Friend *f_del = orma_deleteFromFriend(o->db);
                    int64_t affected_rows2 = f_del->pubkeyEq(f_del, csb((const char *)(*pd)->pubkey->s))->execute(f_del);
                    dbg(LOGLEVEL_INFO, "deleted friend (affected rows): %d", (int)affected_rows2);
                }
            }
        }
        pd++;
    }
    orma_free_FriendList(pl);
}

void getGroupIdHex_groupnumber(const Tox *tox, uint32_t group_number, char *hex)
{
    uint8_t _bin[tox_public_key_size()];
    CLEAR(_bin);
    tox_group_get_chat_id(tox, group_number, _bin, NULL);
    bin2upHex(_bin, TOX_GROUP_CHAT_ID_SIZE, hex, tox_group_key_hex_size);
}

void getPubKeyHex_friendnumber(const Tox *tox, uint32_t friend_number, char *pubKeyHex)
{
    uint8_t public_key_bin[tox_public_key_size()];
    CLEAR(public_key_bin);
    tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL);
    bin2upHex(public_key_bin, tox_public_key_size(), pubKeyHex, tox_public_key_hex_size);
}

bool is_master_friendnumber(const Tox *tox, uint32_t friend_number)
{
    bool ret = false;
    char *pubKeyHex = calloc(1, tox_public_key_hex_size);
    getPubKeyHex_friendnumber(tox, friend_number, pubKeyHex);
    ret = is_master(pubKeyHex);
    free(pubKeyHex);
    return ret;
}

void friend_request_cb(Tox *tox, const uint8_t *public_key, const uint8_t *message, size_t UNUSED(length), void *UNUSED(user_data))
{
    char public_key_hex[tox_public_key_hex_size];
    CLEAR(public_key_hex);
    bin2upHex(public_key, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

    size_t friends = tox_self_get_friend_list_size(tox);

    if (friends == 0) {
        // add first friend as master for this proxy
        dbg(LOGLEVEL_INFO, "add first friend as master for this proxy");
        add_master(public_key_hex);
        tox_friend_add_norequest(tox, public_key, NULL);
        add_friend_to_db(public_key_hex, tox_public_key_hex_size_without_null_termin, true);
        updateToxSavedata(tox);
    } else {
        // once I have a master, I don't add friend's on request, only by command of my master!
        return;
    }

    dbg(LOGLEVEL_INFO, "Got currently %zu friends. New friend request from %s with message: %s",
                friends, public_key_hex, message);

    friends = tox_self_get_friend_list_size(tox);
    dbg(LOGLEVEL_INFO, "Added friend: %s. Number of total friends: %zu", public_key_hex, friends);
}

void friend_message_cb(Tox *tox, uint32_t friend_number, TOX_MESSAGE_TYPE UNUSED(type), const uint8_t *message,
                       size_t length, void *UNUSED(user_data))
{
    // char *default_msg = "YOU are using the old Message format! this is not supported!";
    // tox_friend_send_message(tox, friend_number, type, (uint8_t *) default_msg, strlen(default_msg), NULL);

    dbg(LOGLEVEL_WARN, "YOU are using the old Message format: fnum=%d", friend_number);

    // check for msgV3 -------------------
    if ((message) && (length > (TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH + TOX_MSGV3_GUARD)))
    {
        int pos = length - (TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH + TOX_MSGV3_GUARD);
        // check for guard
        uint8_t g1 = *(message + pos);
        uint8_t g2 = *(message + pos + 1);

        if ((g1 == 0) && (g2 == 0))
        {
            // ok, its a msgV3 message
            uint8_t *msgV3_hash_buffer_bin = (uint8_t *)(message + pos + 2);
            // send ACK now
            uint32_t ts_sec = (uint32_t) get_unix_time();
            uint32_t timestamp_unix = ts_sec;
            uint32_t timestamp_unix_buf = 0;
            xnet_pack_u32((uint8_t *)&timestamp_unix_buf, timestamp_unix);

            const char* msg = "_"; // default message text for msgV3 ACK message
            uint8_t *message_str_v3 = (uint8_t *)calloc(1, (size_t)(strlen(msg) + TOX_MSGV3_GUARD + TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH));
            if (message_str_v3)
            {
                uint8_t* position = message_str_v3;
                memcpy(position, msg, (size_t)(strlen(msg)));
                position = position + strlen(msg);
                position = position + TOX_MSGV3_GUARD;
                memcpy(position, msgV3_hash_buffer_bin, (size_t)(TOX_MSGV3_MSGID_LENGTH));
                position = position + TOX_MSGV3_MSGID_LENGTH;
                memcpy(position, &timestamp_unix_buf, (size_t)(TOX_MSGV3_TIMESTAMP_LENGTH));

                size_t new_len = strlen(msg) + TOX_MSGV3_GUARD + TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH;

                TOX_ERR_FRIEND_SEND_MESSAGE error;
                uint32_t UNUSED(res) = tox_friend_send_message(tox, (uint32_t)friend_number,
                            (int)TOX_MESSAGE_TYPE_HIGH_LEVEL_ACK, (uint8_t *)message_str_v3,
                            (size_t)new_len, &error);

                free(message_str_v3);
            }
        }
    }
    // check for msgV3 -------------------
}

//
// cut message at 999 chars length !!
//
void send_text_message_to_friend(Tox *tox, uint32_t friend_number, const char *fmt, ...)
{
    dbg(LOGLEVEL_DEBUG, "sending message to friend %d", friend_number);
    const int max_msg_len = 1000;
    char msg2[max_msg_len];
    CLEAR(msg2);
    size_t length = 0;

    if (fmt == NULL) {
        dbg(LOGLEVEL_WARN, "send_text_message_to_friend:no message to send");
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg2, (max_msg_len - 1), fmt, ap);
    va_end(ap);
    length = (size_t) strlen(msg2);
#ifdef TOX_HAVE_TOXUTIL
    uint32_t ts_sec = (uint32_t) get_unix_time();
    tox_util_friend_send_message_v2(tox, friend_number, TOX_MESSAGE_TYPE_NORMAL, ts_sec, (const uint8_t *) msg2, length,
                                    NULL, NULL, NULL, NULL);
#else
    // old message format, not support by this proxy!
    tox_friend_send_message(tox, friend_number, TOX_MESSAGE_TYPE_NORMAL, (uint8_t *)msg2, length, NULL);
#endif
}

void friendlist_onConnectionChange(Tox *tox, uint32_t friend_number, TOX_CONNECTION connection_status, void *UNUSED(user_data))
{

    dbg(LOGLEVEL_DEBUG, "friendlist_onConnectionChange:*READY*:friendnum=%d %d", (int) friend_number, (int) connection_status);

    if (is_master_friendnumber(tox, friend_number)) {
        if (connection_status != TOX_CONNECTION_NONE) {
            dbg(LOGLEVEL_INFO, "master is online, send him all cached unsent messages");
            masterIsOnline = true;
            //** NOT fully working yet **// leave_old_friends(tox);
            //** NOT fully working yet **// leave_old_groups(tox);
        } else {
            dbg(LOGLEVEL_INFO, "master went offline, don't send him any more messages.");
            masterIsOnline = false;
        }
    }
}

void self_connection_status_cb(Tox *UNUSED(tox), TOX_CONNECTION connection_status, void *UNUSED(user_data))
{
    switch (connection_status) {
        case TOX_CONNECTION_NONE:
            dbg(LOGLEVEL_INFO, "Connection Status changed to: Offline");
            fprintf(stderr, "Connection Status changed to:Offline\n");
            my_connection_status = TOX_CONNECTION_NONE;
            on_offline();
            break;

        case TOX_CONNECTION_TCP:
            dbg(LOGLEVEL_INFO, "Connection Status changed to: Online via TCP");
            fprintf(stderr, "Connection Status changed to:Online via TCP\n");
            my_connection_status = TOX_CONNECTION_TCP;
            on_online();
            break;

        case TOX_CONNECTION_UDP:
            dbg(LOGLEVEL_INFO, "Connection Status changed to: Online via UDP");
            fprintf(stderr, "Connection Status changed to:Online via UDP\n");
            my_connection_status = TOX_CONNECTION_UDP;
            on_online();
            break;
    }
}

void conference_invite_cb(Tox *tox, uint32_t friend_number, TOX_CONFERENCE_TYPE UNUSED(type), const uint8_t *cookie,
                          size_t length, void *UNUSED(user_data))
{
    if (!is_master_friendnumber(tox, friend_number)) {
        uint8_t *f_name = get_friend_name(tox, friend_number);
        if (f_name)
        {
            dbg(LOGLEVEL_DEBUG, "received conference invite from somebody who's not master!:fnum=%d:fname=%s", friend_number, (char *)f_name);
            free(f_name);
        }
        else
        {
            dbg(LOGLEVEL_DEBUG, "received conference invite from somebody who's not master!:fnum=%d", friend_number);
        }
        return;
    }

    dbg(LOGLEVEL_DEBUG, "received conference invite from fnum:%d", friend_number);
    long conference_num = tox_conference_join(tox, friend_number, cookie, length, NULL);

    dbg(LOGLEVEL_DEBUG, "received conference join: res=%d", (int)conference_num);

    updateToxSavedata(tox);
}

void conference_message_cb(Tox *tox, uint32_t conference_number, uint32_t peer_number, TOX_MESSAGE_TYPE UNUSED(type),
                           const uint8_t *UNUSED(message), size_t UNUSED(length), void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "enter conference_message_cb");
    dbg(LOGLEVEL_DEBUG, "received conference text message conf:%d peer:%d", conference_number, peer_number);

    uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);
    TOX_ERR_CONFERENCE_PEER_QUERY error;
    bool res = tox_conference_peer_get_public_key(tox, conference_number, peer_number, public_key_bin, &error);

    if (res == false) {
        dbg(LOGLEVEL_WARN, "received conference text message from peer without pubkey?");
        return;
    } else {
        char public_key_hex[tox_public_key_hex_size];
        CLEAR(public_key_hex);
        bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

        if (is_master(public_key_hex)) {
            dbg(LOGLEVEL_DEBUG, "received conference text message from master");
        } else {
            uint8_t conference_id_buffer[TOX_CONFERENCE_ID_SIZE + 1];
            CLEAR(conference_id_buffer);
            bool res2 = tox_conference_get_id(tox, conference_number, conference_id_buffer);

            if (res2 == false) {
                dbg(LOGLEVEL_WARN, "conference id unknown?");
                return;
            } else {
                // ** DISABLE ** //
                // Conference messages no longer supported
            }
        }
    }
}

void conference_peer_list_changed_cb(Tox *tox, uint32_t UNUSED(conference_number), void *UNUSED(user_data))
{
    updateToxSavedata(tox);
}

void friend_sync_message_v2_cb(Tox *UNUSED(tox), uint32_t UNUSED(friend_number), const uint8_t *UNUSED(message), size_t UNUSED(length))
{
    dbg(LOGLEVEL_DEBUG, "enter friend_sync_message_v2_cb");
}

void friend_read_receipt_message_v2_cb(Tox *tox, uint32_t friend_number, uint32_t ts_sec, const uint8_t *msgid)
{
    char msgid2_str[tox_public_key_hex_size + 1];
    CLEAR(msgid2_str);
    bin2upHex(msgid, tox_public_key_size(), msgid2_str, tox_public_key_hex_size);

    dbg(LOGLEVEL_DEBUG, "enter friend_read_receipt_message_v2_cb:msgid=%s", msgid2_str);

    // HINT: delete group messages for that incoming receipt, if any
    Group_message *p = orma_deleteFromGroup_message(o->db);
    int64_t affected_rows2 = p->message_sync_hashidEq(p, csb(msgid2_str))->execute(p);
    dbg(LOGLEVEL_DEBUG, "deleteFromGroup_message: affected rows: %d", (int)affected_rows2);
    if (affected_rows2 > 0)
    {
        return;
    }

    // HINT: delete messages for that incoming receipt, if any
    Message *m = orma_deleteFromMessage(o->db);
    int64_t affected_rows3 = m->message_sync_hashidEq(m, csb(msgid2_str))->execute(m);
    dbg(LOGLEVEL_DEBUG, "deleteFromMessage: affected rows: %d", (int)affected_rows3);
    if (affected_rows3 > 0)
    {
        return;
    }

    // HINT: its an ACK, so save it into Message table
    uint32_t raw_message_len = tox_messagev2_size(0, TOX_FILE_KIND_MESSAGEV2_ANSWER, 0);
    uint8_t *raw_message_data = calloc(1, raw_message_len);

    bool res = tox_messagev2_wrap(0, TOX_FILE_KIND_MESSAGEV2_ANSWER,
                                  0, NULL, ts_sec, 0,
                                  raw_message_data, (uint8_t *)msgid);
    if (res){}


    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----
    Message *gm = orma_new_Message(o->db);
    // -------

    uint8_t public_key_bin[tox_public_key_size()];
    CLEAR(public_key_bin);
    tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL);
    char public_key_hex[tox_public_key_hex_size];
    CLEAR(public_key_hex);
    bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

    uint32_t rawMsgSize2 = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
    uint8_t *raw_message2 = calloc(1, rawMsgSize2);
    uint8_t *msgid3 = calloc(1, TOX_PUBLIC_KEY_SIZE);
    tox_messagev2_sync_wrap(raw_message_len, public_key_bin, TOX_FILE_KIND_MESSAGEV2_ANSWER,
                            raw_message_data, 987, 775, raw_message2, msgid3);
    dbg(LOGLEVEL_DEBUG, "friend_read_receipt_message_v2_cb: wrapped raw message = %p TOX_FILE_KIND_MESSAGEV2_SEND", raw_message2);
    char msgid3_str[tox_public_key_hex_size + 1];
    CLEAR(msgid3_str);
    bin2upHex(msgid3, tox_public_key_size(), msgid3_str, tox_public_key_hex_size);
    dbg(LOGLEVEL_DEBUG, "friend_read_receipt_message_v2_cb:msgid2=%s msgid_orig=%s", msgid3_str, msgid2_str);


    // -------
    dbg(LOGLEVEL_DEBUG, "friend_read_receipt_message_v2_cb:public_key_hex=%s", public_key_hex);
    gm->pubkey = csb(public_key_hex);
    // -------
    ASSIGN_B2UH_CSB(gm->datahex, raw_message_data, raw_message_len);
    // -------
    ASSIGN_B2UH_CSB(gm->wrappeddatahex, raw_message2, rawMsgSize2);
    // -------
    gm->timstamp_recv = (uint32_t)get_unix_time();
    // -------
    gm->mtype = TOX_FILE_KIND_MESSAGEV2_ANSWER;
    // -------
    gm->message_hashid = csb(msgid2_str);
    // -------
    gm->message_sync_hashid = csb(msgid3_str);
    // -------
    // -------
    int64_t inserted_id = orma_insertIntoMessage(gm);
    orma_free_Message(gm);
    dbg(LOGLEVEL_DEBUG, "Message ACK inserted id: %lld", (long long)inserted_id);

    free(msgid3);
    free(raw_message2);
    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----
    // ----- SQL -----






    free(raw_message_data);

}

void friend_message_v2_cb(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len)
{
    dbg(LOGLEVEL_DEBUG, "enter friend_message_v2_cb");

#ifdef TOX_HAVE_TOXUTIL
    // now get the real data from msgV2 buffer
    uint8_t *message_text = calloc(1, raw_message_len);

    if (message_text) {
        // uint32_t ts_sec = tox_messagev2_get_ts_sec(raw_message);
        // uint16_t ts_ms = tox_messagev2_get_ts_ms(raw_message);
        uint32_t text_length = 0;
        bool UNUSED(res) = tox_messagev2_get_message_text(raw_message, (uint32_t) raw_message_len, (bool) false, (uint32_t) 0,
                   message_text, &text_length);
        // dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb:fn=%d res=%d msg=%s", (int) friend_number, (int) res, (char *) message_text);

        if (is_master_friendnumber(tox, friend_number)) {
            if ((strlen((char *) message_text) == (strlen("fp:") + tox_public_key_hex_size))
                    &&
                    (
                     strncmp((char *) message_text, "fp:", strlen("fp:")) == 0
                    )
               ) {
                char *pubKey = (char *)(message_text + 3);
                uint8_t public_key_bin[tox_public_key_size()];
                hex_string_to_bin(pubKey, tox_public_key_size() * 2, (char *) public_key_bin, tox_public_key_size());
                tox_friend_add_norequest(tox, public_key_bin, NULL);
                add_friend_to_db(pubKey, tox_public_key_hex_size_without_null_termin, false);
                updateToxSavedata(tox);
            } else if (
                          strlen((char *) message_text) == strlen("DELETE_EVERYTHING")
                       && strncmp((char *) message_text, "DELETE_EVERYTHING", (size_t)(strlen("DELETE_EVERYTHING"))) == 0
                      ) {
                killSwitch();
            } else {
                // send_text_message_to_friend(tox, friend_number, "Sorry, but this command has not been understood, please check the implementation or contact the developer.");
            }
        } else {
            // nicht vom master, also wohl ein freund vom master.




            if (masterIsOnline == false)
            {
                dbg(LOGLEVEL_DEBUG, "ping_push_service:friend_message_v2_cb");
                if (ping_push_service() == 1)
                {
                    ping_push_service();
                }
            }




            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            Message *gm = orma_new_Message(o->db);
            // -------

            uint8_t public_key_bin[tox_public_key_size()];
            CLEAR(public_key_bin);
            tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL);
            char public_key_hex[tox_public_key_hex_size];
            CLEAR(public_key_hex);
            bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

            uint8_t *msg_id = calloc(1, tox_public_key_size());
            tox_messagev2_get_message_id(raw_message, msg_id);
            char msg_id_str[tox_public_key_hex_size + 1];
            CLEAR(msg_id_str);
            bin2upHex(msg_id, tox_public_key_size(), msg_id_str, tox_public_key_hex_size);
            dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb:New message from %s msg_type=%d msg_id=%s", public_key_hex, TOX_FILE_KIND_MESSAGEV2_SEND, msg_id_str);
            free(msg_id);

            // ----------------------
            // ----------------------
            uint32_t rawMsgSize2 = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
            uint8_t *raw_message2 = calloc(1, rawMsgSize2);
            uint8_t *msgid2 = calloc(1, TOX_PUBLIC_KEY_SIZE);
            tox_messagev2_sync_wrap(raw_message_len, public_key_bin, TOX_FILE_KIND_MESSAGEV2_SEND,
                                    raw_message, 987, 775, raw_message2, msgid2);
            dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb: wrapped raw message = %p TOX_FILE_KIND_MESSAGEV2_SEND", raw_message2);
            char msgid2_str[tox_public_key_hex_size + 1];
            CLEAR(msgid2_str);
            bin2upHex(msgid2, tox_public_key_size(), msgid2_str, tox_public_key_hex_size);
            dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb:msgid2=%s msgid_orig=%s", msgid2_str, msg_id_str);


            // -------
            dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb:public_key_hex=%s", public_key_hex);
            gm->pubkey = csb(public_key_hex);
            // -------
            ASSIGN_B2UH_CSB(gm->datahex, raw_message, raw_message_len);
            // -------
            ASSIGN_B2UH_CSB(gm->wrappeddatahex, raw_message2, rawMsgSize2);
            // -------
            gm->timstamp_recv = (uint32_t)get_unix_time();
            // -------
            gm->mtype = TOX_FILE_KIND_MESSAGEV2_SEND;
            // -------
            gm->message_hashid = csb(msg_id_str);
            // -------
            gm->message_sync_hashid = csb(msgid2_str);
            // -------
            // -------
            int64_t inserted_id = orma_insertIntoMessage(gm);
            orma_free_Message(gm);
            dbg(LOGLEVEL_DEBUG, "Message inserted id: %lld", (long long)inserted_id);

            free(msgid2);
            free(raw_message2);
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----








            // send back an ACK, that toxproxy has received the message
            if (raw_message_len >= TOX_PUBLIC_KEY_SIZE)
            {
                uint8_t msgid_acked[TOX_PUBLIC_KEY_SIZE];
                memcpy(msgid_acked, raw_message, TOX_PUBLIC_KEY_SIZE);

                char msgid_acked_str[tox_public_key_hex_size + 1];
                CLEAR(msgid_acked_str);
                bin2upHex(msgid_acked, tox_public_key_size(), msgid_acked_str, tox_public_key_hex_size);
                dbg(LOGLEVEL_DEBUG, "friend_message_v2_cb:msgid_acked=%s", msgid_acked_str);

                tox_util_friend_send_msg_receipt_v2(tox, friend_number, msgid_acked, 0);
            }
        }

        free(message_text);
    }

#endif
}

/*
 * A friend of the master has edited (corrected) one of his older messages.
 * It is saved like a normal message and later sent to the master.
 */
void friend_correct_message_v2_cb(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len)
{
    dbg(LOGLEVEL_DEBUG, "enter friend_correct_message_v2_cb");

    // HINT: the raw message starts with the id of the edit
    if ((raw_message == NULL) || (raw_message_len < TOX_PUBLIC_KEY_SIZE) || (raw_message_len > TOX_MAX_FILETRANSFER_SIZE_MSGV2))
    {
        return;
    }

    if (is_master_friendnumber(tox, friend_number))
    {
        return;
    }

    uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);
    if (!tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL))
    {
        return;
    }
    char public_key_hex[tox_public_key_hex_size];
    CLEAR(public_key_hex);
    bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

    uint8_t msg_id[TOX_PUBLIC_KEY_SIZE];
    memcpy(msg_id, raw_message, TOX_PUBLIC_KEY_SIZE);
    char msg_id_str[tox_public_key_hex_size + 1];
    CLEAR(msg_id_str);
    bin2upHex(msg_id, tox_public_key_size(), msg_id_str, tox_public_key_hex_size);

    // HINT: the friend sends the edit again if he did not get our receipt. save it only once
    Message *m = orma_selectFromMessage(o->db);
    int64_t already_saved = m->message_hashidEq(m, csb(msg_id_str))->pubkeyEq(m, csb(public_key_hex))->count(m);

    if (already_saved == 0)
    {
        uint32_t wrapped_len = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
        uint8_t *wrapped_message = calloc(1, wrapped_len);
        if (wrapped_message == NULL)
        {
            // no receipt, so the friend will send it again later
            return;
        }
        uint8_t sync_id[TOX_PUBLIC_KEY_SIZE];
        CLEAR(sync_id);
        if (!tox_messagev2_sync_wrap(raw_message_len, public_key_bin, TOX_FILE_KIND_MESSAGEV2_ALTER,
                                     raw_message, 987, 775, wrapped_message, sync_id))
        {
            free(wrapped_message);
            return;
        }
        char sync_id_str[tox_public_key_hex_size + 1];
        CLEAR(sync_id_str);
        bin2upHex(sync_id, tox_public_key_size(), sync_id_str, tox_public_key_hex_size);

        Message *gm = orma_new_Message(o->db);
        gm->pubkey = csb(public_key_hex);
        ASSIGN_B2UH_CSB(gm->datahex, raw_message, raw_message_len);
        ASSIGN_B2UH_CSB(gm->wrappeddatahex, wrapped_message, wrapped_len);
        gm->timstamp_recv = (uint32_t)get_unix_time();
        gm->mtype = TOX_FILE_KIND_MESSAGEV2_ALTER;
        gm->message_hashid = csb(msg_id_str);
        gm->message_sync_hashid = csb(sync_id_str);
        int64_t inserted_id = orma_insertIntoMessage(gm);
        orma_free_Message(gm);
        free(wrapped_message);
        dbg(LOGLEVEL_DEBUG, "friend_correct_message_v2_cb: inserted id: %lld", (long long)inserted_id);
        if (inserted_id < 0)
        {
            // no receipt, so the friend will send it again later
            return;
        }

        // HINT: only for a new edit, not when the friend sends the same edit again
        if (masterIsOnline == false)
        {
            dbg(LOGLEVEL_DEBUG, "ping_push_service:friend_correct_message_v2_cb");
            ping_push_service();
        }
    }

    tox_util_friend_send_msg_receipt_v2(tox, friend_number, msg_id, 0);
}

void friend_lossless_packet_cb(Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length, void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "enter friend_lossless_packet_cb");

    if (length == 0) {
        dbg(LOGLEVEL_DEBUG, "received empty lossless package!");
        return;
    }

    if (!is_master_friendnumber(tox, friend_number)) {
        if (data[0] != 170)
        {
            if (length > 0)
            {
                dbg(LOGLEVEL_DEBUG, "received lossless package from somebody who's not master! : id=%d", (int)data[0]);
            }
            else
            {
                dbg(LOGLEVEL_DEBUG, "received lossless package from somebody who's not master!");
            }
        }
        return;
    }

    if (data[0] == CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH) {
        killSwitch();
    } else if (data[0] == CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN) {
        if ((length > NOTI__device_token_min_len) && (length < NOTI__device_token_max_len))
        {
            // sqltoken
            dbg(LOGLEVEL_DEBUG, "received CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN message");
            char* tmp = calloc(1, (length + 1));
            memcpy(tmp, (data + 1), (length - 1));
            dbg(LOGLEVEL_DEBUG, "CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN: %s", tmp);
            fprintf(stderr, "received token:%s\n", tmp);
            // save notification token to file
            add_token(tmp);
            free(tmp);
            read_token_from_db();
        }
        return;
    } else if (data[0] == CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY) {
        if (length != tox_public_key_size() + 1) {
            dbg(LOGLEVEL_WARN, "received ControlProxyMessageType_pubKey message with wrong size");
            return;
        }

        const uint8_t *public_key = data + 1;
        tox_friend_add_norequest(tox, public_key, NULL);
        updateToxSavedata(tox);
        char public_key_hex[tox_public_key_hex_size];
        CLEAR(public_key_hex);
        bin2upHex(public_key, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);
        update_friend_timestamp_in_db(public_key_hex, tox_public_key_hex_size_without_null_termin, timestamp_now());
        dbg(LOGLEVEL_DEBUG, "added friend of my master (norequest) with pubkey: %s", public_key_hex);
        // Mark this friend as seen in the current sync session
        db_mark_friend_as_seen(public_key_hex);
        dbg(LOGLEVEL_DEBUG, "db_mark_friend_as_seen for friend: %s", public_key_hex);

    } else if (data[0] == CONTROL_PROXY_MESSAGE_TYPE_GROUP_ID_FOR_PROXY) {
        if (length != (TOX_GROUP_CHAT_ID_SIZE) + 1) {
            dbg(LOGLEVEL_WARN, "received ControlProxyMessageType_groupId message with wrong size");
            return;
        }

        const uint8_t *public_key = data + 1;
        char public_key_hex[tox_public_key_hex_size];
        CLEAR(public_key_hex);
        bin2upHex(public_key, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);
        update_group_timestamp_in_db(public_key_hex, tox_public_key_hex_size_without_null_termin, timestamp_now());
        dbg(LOGLEVEL_DEBUG, "update group timestamp of groupid: %s", public_key_hex);
        on_group_id_received(public_key_hex);
        dbg(LOGLEVEL_DEBUG, "on_group_id_received for groupid: %s", public_key_hex);

    } else if (data[0] == 170) {
        // toxutil.c CAP_PACKET_ID
    } else {
        dbg(LOGLEVEL_INFO, "received unexpected ControlProxyMessageType:id=%d", (int)data[0]);
    }
}

void send_sync_msgs_of_friend__messages(Tox *tox)
{
    Message *p = orma_selectFromMessage(o->db);
    MessageList *pl = p->orderBytimstamp_recvAsc(p)->toList(p);
    // dbg(LOGLEVEL_DEBUG, "pl->items=%lld", (long long)pl->items);
    Message **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        if (i == 0)
        {
            if (masterIsOnline == false)
            {
                dbg(LOGLEVEL_DEBUG, "ping_push_service:send_sync_msgs_of_friend__messages");
                if (ping_push_service() == 1)
                {
                    ping_push_service();
                }
            }
        }
        // HINT: an older app of the master would ignore edits. keep them until the app is updated
        if (((*pd)->mtype == TOX_FILE_KIND_MESSAGEV2_ALTER) && (!tox_util_friend_can_correct_message_v2(tox, 0)))
        {
            pd++;
            continue;
        }

        uint32_t rawMsgSize2 = ((*pd)->wrappeddatahex->l) / 2;
        uint8_t raw_message2[rawMsgSize2 + 1];
        memset(raw_message2, 0, (rawMsgSize2 + 1));
        H2B((*pd)->wrappeddatahex->s, raw_message2);

        TOX_ERR_FRIEND_SEND_MESSAGE error;
        bool res2 = tox_util_friend_send_sync_message_v2(tox, 0, raw_message2, rawMsgSize2, &error);
        dbg(LOGLEVEL_DEBUG, "send_sync_msgs_of_friend__messages: send_sync_msg res=%d; error=%d", (int)res2, error);

        pd++;
    }
    orma_free_MessageList(pl);
}

void send_sync_msgs_of_friend__groupmsgs(Tox *tox)
{
    Group_message *p = orma_selectFromGroup_message(o->db);
    Group_messageList *pl = p->orderBytimstamp_recvAsc(p)->toList(p);
    // dbg(LOGLEVEL_DEBUG, "pl->items=%lld", (long long)pl->items);
    Group_message **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        if (i == 0)
        {
            if (masterIsOnline == false)
            {
                dbg(LOGLEVEL_DEBUG, "ping_push_service:send_sync_msgs_of_friend__groupmsgs");
                if (ping_push_service() == 1)
                {
                    ping_push_service();
                }
            }
        }
        uint32_t rawMsgSize2 = ((*pd)->wrappeddatahex->l) / 2;
        uint8_t raw_message2[rawMsgSize2 + 1];
        memset(raw_message2, 0, (rawMsgSize2 + 1));
        H2B((*pd)->wrappeddatahex->s, raw_message2);

        TOX_ERR_FRIEND_SEND_MESSAGE error;
        bool res2 = tox_util_friend_send_sync_message_v2(tox, 0, raw_message2, rawMsgSize2, &error);
        dbg(LOGLEVEL_DEBUG, "send_sync_msgs_of_friend__groupmsgs: send_sync_msg res=%d; error=%d rawMsgSize2=%d", (int)res2, error, (int)rawMsgSize2);

        pd++;
    }
    orma_free_Group_messageList(pl);
}

/*
 * HINT: this function sends friend messages and group messages to master
 */
void send_sync_msgs(Tox *tox)
{
    send_sync_msgs_of_friend__groupmsgs(tox);
    send_sync_msgs_of_friend__messages(tox);
}

struct curl_string {
    char *ptr;
    size_t len;
};

static void curl_init_string(struct curl_string *s)
{
    s->len = 0;
    s->ptr = calloc(1, s->len + 1);

    if (s->ptr == NULL)
    {
        dbg(LOGLEVEL_ERROR, "malloc() failed");
        exit(EXIT_FAILURE);
    }

    s->ptr[0] = '\0';
}

static size_t curl_writefunc(void *ptr, size_t size, size_t nmemb, struct curl_string *s)
{
    size_t new_len = s->len + size*nmemb;
    s->ptr = realloc(s->ptr, new_len+1);

    if (s->ptr == NULL)
    {
        dbg(LOGLEVEL_ERROR, "realloc() failed");
        exit(EXIT_FAILURE);
    }

    memcpy(s->ptr+s->len, ptr, size*nmemb);
    s->ptr[new_len] = '\0';
    s->len = new_len;

    return size*nmemb;
}

/*
 * return: 0 --> ok
 *         1 --> error
 */
int ping_push_service()
{
    dbg(LOGLEVEL_DEBUG, "ping_push_service");

    if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_NONE)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service:NOTIFICATION_METHOD NONE");
        return 1;
    }

    if (!NOTIFICATION__device_token)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service: No NOTIFICATION__device_token");
        return 1;
    }

    if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service:NOTIFICATION_METHOD GOTIFY_UP");
        need_send_notification = 1;
        return 1;
    }
    else
    {
        return 1;
    }
}

/* TODO: CHECK */
static void *notification_thread_func(void *UNUSED(data))
{
    uint64_t back_off_base_time = 0;

    while (notification_thread_stop == 0)
    {
        if (need_send_notification == 1)
        {
            if (!NOTIFICATION__device_token)
            {
                // no notification token
            }
            else
            {
                if ((back_off_base_time == 0) || (current_time_monotonic_app() > back_off_base_time))
                {
                    if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
                    {
                        dbg(LOGLEVEL_DEBUG, "ping_push_service:NOTIFICATION_METHOD UNIFIEDPUSH");
                        int result = 1;
                        CURL *curl = NULL;
                        CURLcode res = 0;

                        size_t max_buf_len = strlen(NOTIFICATION__device_token) + 1;

                        if (
                            (max_buf_len <= strlen(NOTIFICATION_GOTIFY_UP_PREFIX))
                            ||
                            (strncmp(NOTIFICATION_GOTIFY_UP_PREFIX, NOTIFICATION__device_token, strlen(NOTIFICATION_GOTIFY_UP_PREFIX)) != 0)
                        )
                        {
                            // HINT: token does not start with "https://"
                        }
                        else
                        {
                            char buf[max_buf_len + 1];
                            memset(buf, 0, max_buf_len + 1);
                            snprintf(buf, max_buf_len, "%s", NOTIFICATION__device_token);

                            curl = curl_easy_init();

                            if (curl)
                            {
                                struct curl_string s;
                                curl_init_string(&s);

    #ifdef WIN32
    /*
    Starting with libcurl 7.71.0 it has the ability to use the Windows CA cert store
    when built to use OpenSSL.
    You then need to use the CURLOPT_SSL_OPTIONS option and set the correct
    bit in the bitmask: CURLSSLOPT_NATIVE_CA.
    */

                                dbg(LOGLEVEL_INFO, "setting CURLSSLOPT_NATIVE_CA on Windows platform");
                                curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
                                // WARNING: for some reason there are still issues with windows and CA store.
                                // so ne need to turn off SSL verification of certs :-(
                                // otherwise we get: "curl_easy_perform() failed: SSL peer certificate or SSH remote key was not OK"
                                curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    #endif

                                curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "ping=1");
                                curl_easy_setopt(curl, CURLOPT_URL, buf);
                                curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 6.1; rv:60.0) Gecko/20100101 Firefox/60.0");

                                struct curl_slist *headers_list = NULL;
                                // add webpush needed headers
                                headers_list = curl_slist_append(headers_list, "TTL: 18000"); // 5 hours in seconds
                                headers_list = curl_slist_append(headers_list, "Content-Encoding: aes128gcm");
                                curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers_list);

                                dbg(LOGLEVEL_DEBUG, "request=%s", buf);

                                curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_writefunc);
                                curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);

                                res = curl_easy_perform(curl);

                                if (res != CURLE_OK)
                                {
                                    dbg(LOGLEVEL_DEBUG, "curl_easy_perform() failed: %s", curl_easy_strerror(res));
                                }
                                else
                                {
                                    long http_code = 0;
                                    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
                                    if ((http_code < 300) && (http_code > 199))
                                    {
                                        dbg(LOGLEVEL_DEBUG, "server_answer:OK:CURLINFO_RESPONSE_CODE=%ld, %s", http_code, s.ptr);
                                        result = 0;
                                    }
                                    else if (http_code == 429) // "Too Many Requests"
                                    {
                                        back_off_base_time = current_time_monotonic_app() + TWO_HOURS_IN_MILLIS;
                                        dbg(LOGLEVEL_DEBUG, "server_answer:Too Many Requests:backing off for 2 hours ...");
                                        usleep_usec(1000L * (uint64_t)TWO_HOURS_IN_MILLIS); // sleep 2 hours
                                    }
                                    else
                                    {
                                        dbg(LOGLEVEL_DEBUG, "server_answer:ERROR:CURLINFO_RESPONSE_CODE=%ld, %s", http_code, s.ptr);
                                        result = 0; // do not retry, or the server may be spammed
                                    }
                                    free(s.ptr);
                                    s.ptr = NULL;
                                }

                                curl_slist_free_all(headers_list);
                                curl_easy_cleanup(curl);
                            }

                            if (result == 0)
                            {
                                need_send_notification = 0;
                            }
                        }
                    }
                }
            }
        }
        usleep_usec(1000 * 500); // sleep 500 ms
    }

    dbg(LOGLEVEL_INFO, "Notification:Clean thread exit!");
    pthread_exit(0);
}

static void group_message_callback(Tox *tox, uint32_t groupnumber, uint32_t peer_number, TOX_MESSAGE_TYPE UNUSED(type),
                                   const uint8_t *message, size_t length, uint32_t message_id, void *UNUSED(userdata))
{
    dbg(LOGLEVEL_DEBUG, "received group text message group:%d peer:%d", groupnumber, peer_number);

    uint8_t public_key_bin[TOX_GROUP_PEER_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);
    Tox_Err_Group_Peer_Query error;
    bool res = tox_group_peer_get_public_key(tox, groupnumber, peer_number, public_key_bin, &error);

    if (res == false) {
        dbg(LOGLEVEL_DEBUG, "received group text message from peer without pubkey?");
        return;
    } else {
        uint8_t group_id_buffer[TOX_GROUP_CHAT_ID_SIZE];
        CLEAR(group_id_buffer);
        bool res2 = tox_group_get_chat_id(tox, groupnumber, group_id_buffer, NULL);
        if (res2 == false) {
            dbg(LOGLEVEL_WARN, "group id unknown?");
            return;
        } else {

            if (masterIsOnline == false)
            {
                dbg(LOGLEVEL_DEBUG, "ping_push_service:group_message_callback");
                if (ping_push_service() == 1)
                {
                    ping_push_service();
                }
            }

            char public_key_hex[tox_public_key_hex_size];
            CLEAR(public_key_hex);
            bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

#define HEX_MSG_NUM_LEN_COLON 9

            // --------- old way ---------
            // --------- old way ---------
            // --------- old way ---------
            // writeConferenceMessageHelper(tox, group_id_buffer, newmsg, (length + HEX_MSG_NUM_LEN_COLON), public_key_hex, 1);
            // --------- old way ---------
            // --------- old way ---------
            // --------- old way ---------

            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            Group_message *gm = orma_new_Group_message(o->db);
            // -------
            size_t length_m_text = length + 64 + HEX_MSG_NUM_LEN_COLON;
            uint8_t *message_m = calloc(1, length_m_text);
            // put peer pubkey as uppercase hex in front of message
            memcpy(message_m, public_key_hex, 64);
            // add uint32_t message_id (as lowercase hex) + ":" in front of the text message bytes!!
            uint8_t *t1 = (uint8_t *)(&(message_id));
            uint8_t *t2 = t1 + 1;
            uint8_t *t3 = t1 + 2;
            uint8_t *t4 = t1 + 3;
            sprintf((char *)(message_m + 64), "%02x%02x%02x%02x:", *t4, *t3, *t2, *t1); // BEWARE: this adds a NULL byte at the end
            // put message bin after peer pubkey
            memcpy(message_m + 64 + HEX_MSG_NUM_LEN_COLON, message, length);

            uint32_t raw_message_len = tox_messagev2_size(length_m_text, TOX_FILE_KIND_MESSAGEV2_SEND, 0);
            dbg(LOGLEVEL_DEBUG, "writeConferenceMessageGr:raw_message_len=%d length_m_text=%d", raw_message_len, (int)length_m_text);
            uint8_t *raw_message_data = calloc(1, raw_message_len);
            uint32_t ts_sec = (uint32_t)get_unix_time();
            char msgid[TOX_PUBLIC_KEY_SIZE];
            CLEAR(msgid);
            bool res = tox_messagev2_wrap(length_m_text, TOX_FILE_KIND_MESSAGEV2_SEND,
                                        0, message_m, ts_sec, 0,
                                        raw_message_data, (uint8_t *)msgid);
            if (res) {}

            char msg_id_hex[tox_public_key_hex_size];
            CLEAR(msg_id_hex);
            bin2upHex((const uint8_t *)msgid, tox_public_key_size(), msg_id_hex, tox_public_key_hex_size);
            dbg(LOGLEVEL_DEBUG, "writeConferenceMessageGr:msg_id_hex=%s", msg_id_hex);



            // ----------------------
            // ----------------------
            uint32_t rawMsgSize2 = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
            uint8_t *raw_message2 = calloc(1, rawMsgSize2);
            uint8_t *msgid2 = calloc(1, TOX_PUBLIC_KEY_SIZE);
            tox_messagev2_sync_wrap(raw_message_len, group_id_buffer, TOX_FILE_KIND_MESSAGEV2_SEND,
                                    raw_message_data, 987, 775, raw_message2, msgid2);
            dbg(LOGLEVEL_DEBUG, "send_sync_msg_single: wrapped raw message = %p TOX_FILE_KIND_MESSAGEV2_SEND", raw_message2);
            char msgid2_str[tox_public_key_hex_size + 1];
            CLEAR(msgid2_str);
            bin2upHex(msgid2, tox_public_key_size(), msgid2_str, tox_public_key_hex_size);
            dbg(LOGLEVEL_DEBUG, "send_sync_msg_single:msgid2=%s msgid_orig=%s", msgid2_str, msg_id_hex);



            // -------
            ASSIGN_B2UH_CSB(gm->groupid, group_id_buffer, TOX_GROUP_CHAT_ID_SIZE);
            // -------
            dbg(LOGLEVEL_DEBUG, "writeConferenceMessageGr:public_key_hex=%s", public_key_hex);
            gm->peerpubkey = csb(public_key_hex);
            // -------
            ASSIGN_B2UH_CSB(gm->datahex, message, length);
            // -------
            ASSIGN_B2UH_CSB(gm->wrappeddatahex, raw_message2, rawMsgSize2);
            // -------
            gm->message_id = message_id;
            // -------
            gm->timstamp_recv = ts_sec;
            // -------
            gm->message_hashid = csb(msg_id_hex);
            // -------
            gm->message_sync_hashid = csb(msgid2_str);
            // -------
            // -------
            int64_t inserted_id = orma_insertIntoGroup_message(gm);
            orma_free_Group_message(gm);
            dbg(LOGLEVEL_DEBUG, "group_message inserted id: %lld", (long long)inserted_id);

            free(message_m);
            free(raw_message_data);

            free(msgid2);
            free(raw_message2);
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
            // ----- SQL -----
        }
    }

}

static void group_invite_cb(Tox *tox, uint32_t friend_number, const uint8_t *invite_data, size_t length,
                                 const uint8_t *UNUSED(group_name), size_t UNUSED(group_name_length), void *UNUSED(user_data))
{
    Tox_Err_Group_Invite_Accept error;

    const int max_len = 1000;
    int random_index_0 = randombytes_uniform(num_entries_name0_list);
    const char *random_entry_0 = name0_list[random_index_0];
    // printf("Random Entry 0: %s\n", random_entry_0);
    int random_index_1 = randombytes_uniform(num_entries_name1_list);
    const char *random_entry_1 = name1_list[random_index_1];
    // printf("Random Entry 1: %s\n", random_entry_1);
    char *new_peer_name = calloc(1, max_len);
    if (new_peer_name != NULL)
    {
        snprintf(new_peer_name, (max_len - 1), "%s %s", random_entry_0, random_entry_1);
        dbg(LOGLEVEL_DEBUG, "new peername=%s", new_peer_name);

        uint32_t new_grp_num = tox_group_invite_accept(tox, friend_number, invite_data, length,
                                    (const uint8_t *)new_peer_name, strlen(new_peer_name),
                                    NULL, 0,
                                    &error);

        if (new_grp_num == UINT32_MAX)
        {
            dbg(LOGLEVEL_WARN, "tox_group_invite_accept failed");
        }
        else
        {
            uint8_t _txp_group_id_bin[tox_group_key_hex_size];
            CLEAR(_txp_group_id_bin);
            Tox_Err_Group_State_Queries err;
            tox_group_get_chat_id(tox, new_grp_num, _txp_group_id_bin, &err);
            if (err == TOX_ERR_GROUP_STATE_QUERIES_OK)
            {
                char _txp_group_id_hex[tox_group_key_hex_size];
                CLEAR(_txp_group_id_hex);
                bin2upHex(_txp_group_id_bin, TOX_GROUP_CHAT_ID_SIZE, _txp_group_id_hex, tox_group_key_hex_size);
                add_group_to_db(_txp_group_id_hex, tox_group_key_hex_size_without_null_termin);
            }

            dbg(LOGLEVEL_INFO, "tox_group_invite_accept:%d", error);
            updateToxSavedata(tox);
        }

        free(new_peer_name);
    }
}

static void group_custom_packet_cb(Tox *tox, uint32_t group_number, uint32_t peer_id, const uint8_t *data, size_t length, void *UNUSED(user_data))
{
    mid_on_group_custom_packet(g_mid_state, tox, group_number, peer_id, data, length);
}

static void group_moderation_cb(Tox *tox, uint32_t group_number, uint32_t source_peer_id, uint32_t target_peer_id, Tox_Group_Mod_Event mod_type, void *UNUSED(user_data))
{
    bool we_were_kicked = mid_on_group_moderation(g_mid_state, tox, group_number, source_peer_id, target_peer_id, mod_type);
    if (we_were_kicked) {
        dbg(LOGLEVEL_WARN, "We were kicked from group %d. Middleware securely wiped state.", group_number);
        // The middleware handles the wipe; you can clear local DB references here if needed.
    }
}

static void group_peer_join_cb(Tox *tox, uint32_t group_number, uint32_t peer_id, void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "Peer %d joined group %d", peer_id, group_number);
    updateToxSavedata(tox);
    mid_on_group_peer_join(g_mid_state, tox, group_number, peer_id);
}

static void group_peer_exit_cb(Tox *tox, uint32_t group_number, uint32_t peer_id, Tox_Group_Exit_Type exit_type,
                                    const uint8_t *UNUSED(name), size_t UNUSED(name_length),
                                    const uint8_t *UNUSED(part_message), size_t UNUSED(length), void *UNUSED(user_data))
{
    switch (exit_type) {
        case TOX_GROUP_EXIT_TYPE_QUIT:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_QUIT", peer_id, group_number, exit_type);
            break;
        case TOX_GROUP_EXIT_TYPE_TIMEOUT:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_TIMEOUT", peer_id, group_number, exit_type);
            break;
        case TOX_GROUP_EXIT_TYPE_DISCONNECTED:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_DISCONNECTED", peer_id, group_number, exit_type);
            break;
        case TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED", peer_id, group_number, exit_type);
            break;
        case TOX_GROUP_EXIT_TYPE_KICK:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_KICK", peer_id, group_number, exit_type);
            break;
        case TOX_GROUP_EXIT_TYPE_SYNC_ERROR:
        dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_SYNC_ERROR", peer_id, group_number, exit_type);
            break;
    }
    updateToxSavedata(tox);

    mid_on_group_peer_exit(g_mid_state, tox, group_number, exit_type);
}

static void group_self_join_cb(Tox *tox, uint32_t group_number, void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "You joined group %d", group_number);
    updateToxSavedata(tox);

    Tox_Err_Group_Self_Query err;
    size_t name_len = tox_group_self_get_name_size(tox, group_number, &err);
    uint8_t *name = NULL;
    if (err == TOX_ERR_GROUP_SELF_QUERY_OK && name_len > 0) {
        name = calloc(1, name_len);
        if (name) {
            tox_group_self_get_name(tox, group_number, name, &err);
        }
    }
    mid_on_group_self_join(g_mid_state, tox, group_number, name ? name : (const uint8_t *)"", name_len);
    if (name) free(name);
}

static void group_join_fail_cb(Tox *tox, uint32_t group_number, Tox_Group_Join_Fail fail_type, void *UNUSED(user_data))
{
    dbg(LOGLEVEL_WARN, "Joining group %d failed. reason: %d", group_number, fail_type);
    updateToxSavedata(tox);
    mid_on_group_delete(g_mid_state, tox, group_number); // Clean up middleware state
}

static void add_all_groups_to_db(const Tox *tox)
{
    size_t num_groups = tox_group_get_number_groups(tox);
    if (num_groups < 1)
    {
        return;
    }
    uint32_t *grouplist = calloc(num_groups, sizeof(uint32_t));
    if (grouplist == NULL)
    {
        return;
    }
    tox_group_get_grouplist(tox, grouplist);
    for(size_t k=0;k<num_groups;k++)
    {
        uint32_t gnum = grouplist[k];
        dbg(LOGLEVEL_DEBUG, "gnum=%d", gnum);
        char *groupIdHex = calloc(1, tox_group_key_hex_size);
        getGroupIdHex_groupnumber(tox, gnum, groupIdHex);
        dbg(LOGLEVEL_DEBUG, "gnum=%s", groupIdHex);
        add_group_to_db(groupIdHex, tox_group_key_hex_size_without_null_termin);
        free(groupIdHex);
    }
    free(grouplist);
}

static void add_all_friends_to_db(const Tox *tox)
{
    size_t num_friends = tox_self_get_friend_list_size(tox);
    if (num_friends < 1)
    {
        return;
    }
    uint32_t *friend_list = calloc(num_friends, sizeof(uint32_t));
    if (friend_list == NULL)
    {
        return;
    }
    tox_self_get_friend_list(tox, friend_list);
    for(size_t k=0;k<num_friends;k++)
    {
        uint32_t fnum = friend_list[k];
        // dbg(LOGLEVEL_DEBUG, "fnum=%d", fnum);
        char *pubKeyHex = calloc(1, tox_public_key_hex_size);
        getPubKeyHex_friendnumber(tox, fnum, pubKeyHex);
        add_friend_to_db(pubKeyHex, tox_public_key_hex_size_without_null_termin,
            is_master_friendnumber(tox, fnum));
        free(pubKeyHex);
    }
    free(friend_list);
}

static void all_groups_peer_name(Tox *tox)
{
    size_t num_groups = tox_group_get_number_groups(tox);
    if (num_groups < 1)
    {
        return;
    }
    uint32_t *grouplist = calloc(num_groups, sizeof(uint32_t));
    if (grouplist == NULL)
    {
        return;
    }
    tox_group_get_grouplist(tox, grouplist);
    for(size_t k=0;k<num_groups;k++)
    {
        uint32_t gnum = grouplist[k];
        Tox_Err_Group_Self_Query error;
        size_t own_name_size = tox_group_self_get_name_size(tox, gnum, &error);
        if (own_name_size == strlen(my_owm_name))
        {
            const int max_len = 1000;
            uint8_t *name = calloc(1, max_len);
            if (name != NULL)
            {
                tox_group_self_get_name(tox, gnum, name, &error);
                if (strncmp((const char *)name, my_owm_name, strlen(my_owm_name)) == 0)
                {
                    int random_index_0 = randombytes_uniform(num_entries_name0_list);
                    const char *random_entry_0 = name0_list[random_index_0];
                    // printf("Random Entry 0: %s\n", random_entry_0);
                    int random_index_1 = randombytes_uniform(num_entries_name1_list);
                    const char *random_entry_1 = name1_list[random_index_1];
                    // printf("Random Entry 1: %s\n", random_entry_1);
                    char *new_peer_name = calloc(1, max_len);
                    if (new_peer_name != NULL)
                    {
                        snprintf(new_peer_name, (max_len - 1), "%s %s", random_entry_0, random_entry_1);
                        tox_group_self_set_name(tox, gnum, (const uint8_t *)new_peer_name, strlen(new_peer_name), NULL);
                        mid_self_set_name(g_mid_state, tox, gnum, (const uint8_t *)new_peer_name, strlen(new_peer_name));
                        dbg(LOGLEVEL_DEBUG, "gnum=%d new peername=%s", gnum, new_peer_name);
                        free(new_peer_name);
                    }
                }
                free(name);
            }
        }
    }
    free(grouplist);
}

void check_current_directory_writeable()
{

#if defined(_WIN32) || defined(__MINGW32__)
    #include <io.h>    // Required for MinGW and Windows
    /* MinGW often defines R_OK/W_OK, but we define them if missing */
    #ifndef R_OK
        #define R_OK 4
    #endif
    #ifndef W_OK
        #define W_OK 2
    #endif
#endif

    const char *dir_path = ".";
    if (access(dir_path, R_OK) == 0) {
        printf("Current directory is readable\n");
    } else {
        printf("Read access denied on current directory\n");
        exit(-3);
    }

    if (access(dir_path, W_OK) == 0) {
        printf("Current directory is writable\n");
    } else {
        printf("Write access denied on current directory\n");
        exit(-4);
    }
}







void db_prepare_new_sync(void)
{
    // Reset the "seen" flag for all groups and friends before the stream starts
    update_all_groups_sync_seen_zero_in_db();
    update_all_friends_sync_seen_zero_in_db();
}

void db_mark_group_as_seen(const char *groupidhex)
{
    // Mark the group as present in this specific sync session
    update_group_sync_seen_in_db(groupidhex, tox_public_key_hex_size_without_null_termin);
}

void db_process_old_sync_items(Tox *tox)
{
    /*
       This runs when a sync finishes successfully.

       1. Increment the missed counter for anything NOT seen this time.
       SQL: UPDATE group SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = 0;

       2. Reset the missed counter to 0 for anything that WAS seen this time.
       SQL: UPDATE group SET missed_sync_count = 0 WHERE sync_seen = 1;

       3. Delete any groups that have missed the last 2 consecutive syncs.
       SQL: DELETE FROM group WHERE missed_sync_count >= 2;
    */
    {
    char *sql2 = "UPDATE \"Group\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0';";
    dbg(LOGLEVEL_INFO, "UPDATE \"Group\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0'");
    CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
    dbg(LOGLEVEL_INFO, "res1: %d", res1);
    }

    {
    Group *g = orma_updateGroup(o->db);
    int64_t affected_rows3 = g->missed_sync_countSet(g, (int32_t)0)->sync_seenEq(g, (int32_t)1)->execute(g);
    dbg(LOGLEVEL_INFO,"missed_sync_countSet: affected rows: %d", (int)affected_rows3);
    }

    Group *p = orma_selectFromGroup(o->db);
    GroupList *pl = p->missed_sync_countGe(p, (int32_t)2)->orderBygroupidAsc(p)->toList(p);
    dbg(LOGLEVEL_INFO, "should leave group: pl->items=%lld", (long long)pl->items);
    Group **pd = pl->l;
    for(int i=0;i<pl->items;i++)
    {
        uint8_t public_key_bin[tox_public_key_size()];
        H2B((*pd)->groupid->s, public_key_bin);

        Tox_Err_Group_State_Queries err1;
        uint32_t group_number = tox_group_by_chat_id(tox, public_key_bin, &err1);

        dbg(LOGLEVEL_INFO, "trying to leave old group: %s res=%d gnum=%d", (*pd)->groupid->s, (int)err1, (int)group_number);

        if ((err1 == TOX_ERR_GROUP_STATE_QUERIES_OK) && (group_number != UINT32_MAX))
        {
            // leave old group
            mid_announce_leave(g_mid_state, tox, group_number);
            tox_group_leave(tox, group_number, (const uint8_t *)"", 0, NULL);
            mid_on_group_delete(g_mid_state, tox, group_number);
            dbg(LOGLEVEL_INFO, "leave old group: %s", (*pd)->groupid->s);
            updateToxSavedata(tox);
        }
        pd++;
    }
    orma_free_GroupList(pl);

    {
        Group *p = orma_deleteFromGroup(o->db);
        int64_t affected_rows2 = p->missed_sync_countGe(p, (int32_t)2)->execute(p);
        dbg(LOGLEVEL_INFO, "have deleted groups (affected rows): %d", (int)affected_rows2);
    }


    // --- FRIEND SYNC AGING LOGIC ---
    {
        // Increment missed counter for friends NOT seen this time (exclude master)
        char *sql2 = "UPDATE \"Friend\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0' AND is_master = '0';";
        dbg(LOGLEVEL_INFO, "UPDATE \"Friend\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0' AND is_master = '0'");
        CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql2);
        dbg(LOGLEVEL_INFO, "res1: %d", res1);
    }

    {
        // Reset missed counter to 0 for friends that WAS seen this time (exclude master)
        Friend *f = orma_updateFriend(o->db);
        int64_t affected_rows3 = f->missed_sync_countSet(f, (int32_t)0)->sync_seenEq(f, (int32_t)1)->is_masterEq(f, (int32_t)0)->execute(f);
        dbg(LOGLEVEL_INFO,"friend missed_sync_countSet: affected rows: %d", (int)affected_rows3);
    }

    {
        // Find friends that have missed >= 2 consecutive syncs
        Friend *p = orma_selectFromFriend(o->db);
        FriendList *pl = p->missed_sync_countGe(p, (int32_t)2)->is_masterEq(p, (int32_t)0)->orderBypubkeyAsc(p)->toList(p);
        dbg(LOGLEVEL_INFO, "should leave old friend: pl->items=%lld", (long long)pl->items);
        Friend **pd = pl->l;
        for(int i=0;i<pl->items;i++)
        {
            uint8_t public_key_bin[tox_public_key_size()];
            H2B((*pd)->pubkey->s, public_key_bin);

            Tox_Err_Friend_By_Public_Key err1;
            uint32_t friend_number = tox_friend_by_public_key(tox, public_key_bin, &err1);

            dbg(LOGLEVEL_INFO, "trying to leave old friend: %s res=%d fnum=%d", (*pd)->pubkey->s, (int)err1, (int)friend_number);

            if ((err1 == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK) && (friend_number != UINT32_MAX))
            {
                // leave old friend
                tox_friend_delete(tox, friend_number, NULL);
                dbg(LOGLEVEL_INFO, "leave old friend: %s", (*pd)->pubkey->s);
                updateToxSavedata(tox);
                check_if_master_is_friend_zero(tox);
            }

            if ((*pd)->pubkey->l > 2) // sanity check, pubkey hex string should be at least 2 char long
            {
                Friend *f_del = orma_deleteFromFriend(o->db);
                int64_t affected_rows2 = f_del->pubkeyEq(f_del, csb((const char *)(*pd)->pubkey->s))->execute(f_del);
                dbg(LOGLEVEL_INFO, "have deleted friend from db (affected rows): %d", (int)affected_rows2);
            }
            pd++;
        }
        orma_free_FriendList(pl);
    }

}

// --- Network Callback ---
void on_group_id_received(const char *groupidhex)
{
    if (g_sync_state == SYNC_IDLE)
    {
        g_sync_state = SYNC_RECEIVING;
        db_prepare_new_sync();
    }

    db_mark_group_as_seen(groupidhex);
    g_last_received_time = time(NULL);
}

// --- Main Loop Logic ---
void check_sync_timeout(Tox *tox)
{
    if (g_sync_state != SYNC_RECEIVING)
    {
        return;
    }

    time_t now = time(NULL);

    // If the partner stops sending IDs for 3 seconds, the sync is over
    if (now - g_last_received_time >= SYNC_TIMEOUT_SEC)
    {
        // Execute the 2-strike aging logic
        db_process_old_sync_items(tox);
        g_sync_state = SYNC_IDLE;
    }
}















int main(int argc, char *argv[])
{
    check_current_directory_writeable();
    openLogFile();

    // ---- test ASAN ----
    // char *x = (char*)malloc(10 * sizeof(char*));
    // free(x);
    // x[0] = 1;
    // ---- test ASAN ----

    fprintf(stdout, "ToxProxy version: %s\n", global_version_string);
    dbg(LOGLEVEL_INFO, "ToxProxy version: %s", global_version_string);
    dbg(LOGLEVEL_INFO, "libsodium version: %s", sodium_version_string());
    dbg(LOGLEVEL_INFO, "toxcore version: v%d.%d.%d", (int)tox_version_major(), (int)tox_version_minor(), (int)tox_version_patch());

#if NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH
    dbg(LOGLEVEL_INFO, "libcurl version: %s", curl_version());
#ifdef WIN32
    dbg(LOGLEVEL_INFO, "libcurl running on Windows");
#endif
#endif

#ifdef __MINGW32__
    mkdir(save_dir);
#else
    mkdir(save_dir, S_IRWXU);
#endif
    create_db();

    // Initialize Middleware
    g_mid_state = mid_new(NULL, NULL, 0);

    use_tor = 0;
    int opt;
    const char     *short_opt = "T";
    struct option   long_opt[] =
    {
        {"help",          no_argument,       NULL, 'h'},
        {"version",       no_argument,       NULL, 'v'},
        {NULL,            0,                 NULL,  0 }
    };


    while ((opt = getopt_long(argc, argv, short_opt, long_opt, NULL)) != -1)
    {
        switch (opt)
        {
            case -1:       /* no more arguments */
            case 0:        /* long options toggles */
                break;

            case 'T':
                use_tor = 1;
                break;

            case 'v':
                printf("ToxProxy version: %s\n", global_version_string);

                if (logfile)
                {
                    fclose(logfile);
                    logfile = NULL;
                }

                return (0);

            case 'h':
                printf("Usage: %s [OPTIONS]\n", argv[0]);
                printf("  -T,                                  use TOR as Relay\n");
                printf("  -v, --version                        show version\n");
                printf("  -h, --help                           print this help and exit\n");
                printf("\n");

                if (logfile)
                {
                    fclose(logfile);
                    logfile = NULL;
                }

                return (0);

            case ':':
            case '?':
                fprintf(stderr, "Try `%s --help' for more information.\n", argv[0]);

                if (logfile)
                {
                    fclose(logfile);
                    logfile = NULL;
                }

                return (-2);

            default:
                fprintf(stderr, "%s: invalid option -- %c\n", argv[0], opt);
                fprintf(stderr, "Try `%s --help' for more information.\n", argv[0]);

                if (logfile)
                {
                    fclose(logfile);
                    logfile = NULL;
                }

                return (-2);
        }
    }

    default_group_timestamp_in_db();
    default_friends_timestamp_in_db();

    read_token_from_db();

    on_start();

    Tox *tox = openTox();

    if (tox == NULL)
    {
        dbg(LOGLEVEL_ERROR, "could not start Tox. STOP NOW");
        fprintf(stderr, "could not start Tox\n");
        exit(130);
    }

    if (sodium_init() == -1) {
        dbg(LOGLEVEL_WARN, "some issue initializing sodium");
    }

    all_groups_peer_name(tox);

    tox_public_key_hex_size = tox_public_key_size() * 2 + 1;
    tox_public_key_hex_size_without_null_termin = tox_public_key_size() * 2;
    tox_address_hex_size = tox_address_size() * 2 + 1;
    tox_address_hex_size_without_null_termin = tox_address_size() * 2;

    uint8_t tox_id_bin[tox_address_size()];
    tox_self_get_address(tox, tox_id_bin);

    char toxid_hbuf[2*tox_address_size() + 1];
    B2UH(tox_id_bin, tox_address_size(), toxid_hbuf);


    // HINT: delete any entries with other toxid in the database -----------
    Self *p2 = orma_deleteFromSelf(o->db);
    int64_t deleted_rows = p2->toxidNotEq(p2, csc(toxid_hbuf, tox_address_hex_size_without_null_termin))->execute(p2);
    if (deleted_rows > 0)
    {
        dbg(LOGLEVEL_WARN, "deleted old toxid count: %lld", (long long)deleted_rows);
    }
    // HINT: delete any entries with other toxid in the database -----------

    {
    Self *p = orma_updateSelf(o->db);
    int64_t affected_rows3 = p->toxidSet(p, csc(toxid_hbuf, tox_address_hex_size_without_null_termin))->execute(p);
    if (affected_rows3 < 1)
    {
        {
        Self *p = orma_new_Self(o->db);
        p->toxid = csc(toxid_hbuf, tox_address_hex_size_without_null_termin);
        int64_t inserted_id = orma_insertIntoSelf(p);
        if (inserted_id < 0)
        {
            dbg(LOGLEVEL_ERROR, "inserting toxid failed");
        }
        else
        {
            dbg(LOGLEVEL_INFO, "inserted toxid: %lld", (long long)inserted_id);
        }
        orma_free_Self(p);
        }
    }
    else
    {
        dbg(LOGLEVEL_INFO, "updated toxid: %lld", (long long)affected_rows3);
    }
    }

#ifdef WRITE_MY_TOXID_TO_FILE
    FILE *fp = fopen(my_toxid_filename_txt, "wb");

    if (fp) {
        fprintf(fp, "%s", toxid_hbuf);
        fclose(fp);
    }

    FILE *fp2 = fopen(my_toxid_filename_txt2, "wb");

    if (fp2) {
        fprintf(fp2, "%s", toxid_hbuf);
        fclose(fp2);
    }
#endif

    migrate_legacy_masterfile();

/*
    // ######## DEBUG ########
    // ######## DEBUG ########
    // ######## DEBUG ########
    // ----------- add master --------------
    // first we need to remove ALL friends. and then add master as friend 0
    {
        for(int i=0;i<2000;i++) {
            tox_friend_delete(tox, i, NULL);
            dbg(LOGLEVEL_INFO, "remove friend num: %d", i);
            updateToxSavedata(tox);
        }
    }
    // -------------------------------------
    uint8_t master_public_key_bin[tox_public_key_size()];
    uint8_t master_public_key_hex[tox_public_key_size()*2 + 1];
    memset(master_public_key_hex, 0, tox_public_key_size()*2 + 1);
    get_master_pubkey_hex((char *)master_public_key_hex);
    hex_string_to_bin((const char*)master_public_key_hex, tox_public_key_size() * 2, (char *) master_public_key_bin, tox_public_key_size());
    tox_friend_add_norequest(tox, master_public_key_bin, NULL);
    updateToxSavedata(tox);
    // ----------- add master --------------
    // ######## DEBUG ########
    // ######## DEBUG ########
    // ######## DEBUG ########
*/


    // ---------- check that master is actually friend number 0 (zero) -----------
    // if this check fails. stop here
    check_if_master_is_friend_zero(tox);
    // ---------- check that master is actually friend number 0 (zero) -----------

#if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
    curl_global_init(CURL_GLOBAL_ALL);
    need_send_notification = 0;
    notification_thread_stop = 0;

    if (pthread_create(&notification_thread, NULL, notification_thread_func, (void *)NULL) != 0)
    {
        dbg(LOGLEVEL_ERROR, "Notification Thread create failed");
    }
    else
    {
#ifndef __APPLE__
        pthread_setname_np(notification_thread, "t_notif");
#endif
        dbg(LOGLEVEL_INFO, "Notification Thread successfully created");
    }
#endif

    add_all_groups_to_db(tox);
    add_all_friends_to_db(tox);

    tox_self_set_name(tox, (uint8_t *) my_owm_name, strlen(my_owm_name), NULL);

    const char *status_message = "Proxy for your messages";
    tox_self_set_status_message(tox, (uint8_t *) status_message, strlen(status_message), NULL);

    dbg(LOGLEVEL_INFO, "Tox bootstrapping ...");
    bootstrap(tox);

    dbg(LOGLEVEL_INFO, "ToxProxy startup completed");
    dbg(LOGLEVEL_INFO, "My Tox ID = %s", toxid_hbuf);

    size_t num_friends = tox_self_get_friend_list_size(tox);
    dbg(LOGLEVEL_INFO, "num_friends=%d", (int)num_friends);
    size_t num_conferences = tox_conference_get_chatlist_size(tox);
    dbg(LOGLEVEL_INFO, "num_conferences=%d", (int)num_conferences);
    size_t num_groups = tox_group_get_number_groups(tox);
    dbg(LOGLEVEL_INFO, "num_groups=%d", (int)num_groups);


    tox_callback_friend_request(tox, friend_request_cb);
    tox_callback_friend_message(tox, friend_message_cb);

#ifdef TOX_HAVE_TOXUTIL
    dbg(LOGLEVEL_INFO, "using toxutil");
    tox_utils_callback_self_connection_status(tox, self_connection_status_cb);
    tox_callback_self_connection_status(tox, tox_utils_self_connection_status_cb);
    tox_utils_callback_friend_connection_status(tox, friendlist_onConnectionChange);
    tox_callback_friend_connection_status(tox, tox_utils_friend_connection_status_cb);
    tox_utils_callback_friend_lossless_packet(tox, friend_lossless_packet_cb);
    tox_callback_friend_lossless_packet(tox, tox_utils_friend_lossless_packet_cb);
    // tox_utils_callback_file_recv_control(tox, on_file_control);
    tox_callback_file_recv_control(tox, tox_utils_file_recv_control_cb);
    // tox_utils_callback_file_chunk_request(tox, on_file_chunk_request);
    tox_callback_file_chunk_request(tox, tox_utils_file_chunk_request_cb);
    // tox_utils_callback_file_recv(tox, on_file_recv);
    tox_callback_file_recv(tox, tox_utils_file_recv_cb);
    // tox_utils_callback_file_recv_chunk(tox, on_file_recv_chunk);
    tox_callback_file_recv_chunk(tox, tox_utils_file_recv_chunk_cb);
    tox_utils_callback_friend_message_v2(tox, friend_message_v2_cb);
    tox_utils_callback_friend_correct_message_v2(tox, friend_correct_message_v2_cb);
    tox_utils_callback_friend_read_receipt_message_v2(tox, friend_read_receipt_message_v2_cb);
    tox_utils_callback_friend_sync_message_v2(tox, friend_sync_message_v2_cb);
    tox_callback_conference_invite(tox, conference_invite_cb);
    tox_callback_conference_message(tox, conference_message_cb);
    tox_callback_conference_peer_list_changed(tox, conference_peer_list_changed_cb);
#else
    dbg(LOGLEVEL_ERROR, "NOT using toxutil");
    tox_callback_self_connection_status(tox, self_connection_status_cb);
    tox_callback_friend_connection_status(tox, friendlist_onConnectionChange);
#endif

    tox_callback_group_message(tox, group_message_callback);
    tox_callback_group_invite(tox, group_invite_cb);
    tox_callback_group_peer_join(tox, group_peer_join_cb);
    tox_callback_group_peer_exit(tox, group_peer_exit_cb);
    tox_callback_group_self_join(tox, group_self_join_cb);
    tox_callback_group_join_fail(tox, group_join_fail_cb);
    tox_callback_group_custom_packet(tox, group_custom_packet_cb);
    tox_callback_group_moderation(tox, group_moderation_cb);

    updateToxSavedata(tox);

    {
        Group_message *p = orma_selectFromGroup_message(o->db);
        Group_messageList *pl = p->toList(p);
        // dbg(LOGLEVEL_DEBUG, "pl->items=%lld", (long long)pl->items);
        if (pl->items > 0)
        {
            dbg(LOGLEVEL_DEBUG, "ping_push_service:have_any_groupmessages");
            if (ping_push_service() == 1)
            {
                ping_push_service();
            }
        }
        orma_free_Group_messageList(pl);
    }



    long long unsigned int cur_time = time(NULL);
    long long loop_counter = 0;
    int max_tries = 2;

    int try = 0;

    uint8_t off = 1;

    while (1) {
        tox_iterate(tox, NULL);
        mid_iterate(g_mid_state, tox);
        usleep_usec(tox_iteration_interval(tox) * 1000);


        if (tox_self_get_connection_status(tox) && off) {
            dbg(LOGLEVEL_INFO, "Tox online, took %llu seconds", time(NULL) - cur_time);

            fprintf(stdout, "#############################################################\n");
            fprintf(stdout, "#############################################################\n");
            fprintf(stdout, "\n");
            fprintf(stdout, "ToxID:%s\n", toxid_hbuf);
            fprintf(stdout, "\n");
            fprintf(stdout, "#############################################################\n");
            fprintf(stdout, "#############################################################\n");

            off = 0;
            break;
        }

        c_sleep(20);
        loop_counter++;

        if (loop_counter > (50 * 20)) {
            try++;

            loop_counter = 0;
            // if not yet online, bootstrap every 20 seconds
            dbg(LOGLEVEL_WARN, "Tox NOT online yet, (startup) bootstrapping again ...");
            bootstrap(tox);

            if (try >= max_tries) {
                    dbg(LOGLEVEL_WARN, "Tox NOT online for a long time, breaking bootstrap loop and starting iteration anyway.");

                    fprintf(stdout, "#############################################################\n");
                    fprintf(stdout, "#############################################################\n");
                    fprintf(stdout, "\n");
                    fprintf(stdout, "ToxID:%s\n", toxid_hbuf);
                    fprintf(stdout, "\n");
                    fprintf(stdout, "#############################################################\n");
                    fprintf(stdout, "#############################################################\n");

                    // break the loop and start anyway
                    // we will bootstrap again later if we are not online every few seconds
                    break;
                }
        }
    }

    tox_loop_running = 1;
    signal(SIGINT, sigint_handler);
#ifndef __APPLE__
    pthread_setname_np(pthread_self(), "t_main");
#endif

    int i = 0;

    while (tox_loop_running) {
        tox_iterate(tox, NULL);
        mid_iterate(g_mid_state, tox);
        usleep_usec(tox_iteration_interval(tox) * 1000);
        // usleep_usec(50 * 1000);

// HINT: this is only an approximation
#define RETRY_SYNC_EVERY_X_SECONDS 20

        if ((masterIsOnline == true) && (i % (20 * RETRY_SYNC_EVERY_X_SECONDS) == 0)) {
            send_sync_msgs(tox);
        }

        // TODO: this is just to make sure stuff is saved
        //       make it better!
        if (i % 30000 == 0) {
            updateToxSavedata(tox);
        }

        i++;

        // check if we are offline for a while (more than 30 seconds)
        int am_i_online = 0;

        switch (my_connection_status) {
            case TOX_CONNECTION_NONE:
                break;

            case TOX_CONNECTION_TCP:
                am_i_online = 1;
                break;

            case TOX_CONNECTION_UDP:
                am_i_online = 1;
                break;

            default:
                break;
        }

        if (am_i_online == 0) {
            if ((my_last_online_ts + (BOOTSTRAP_AFTER_OFFLINE_SECS * 1000)) < (uint32_t)get_unix_time()) {
                // then bootstap again
                dbg(LOGLEVEL_INFO, "Tox NOT online, bootstrapping again ...");
                bootstrap(tox);
                // reset timestamp, that we do not bootstrap on every tox_iterate() loop
                my_last_online_ts = (uint32_t)get_unix_time();
            }
        }

        check_sync_timeout(tox);

    }

#ifdef TOX_HAVE_TOXUTIL
    tox_utils_kill(tox);
#else
    tox_kill(tox);
#endif

#if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
    notification_thread_stop = 1;
    pthread_join(notification_thread, NULL);

    curl_global_cleanup();
#endif

    mid_free(g_mid_state);
    shutdown_db();

    if (logfile) {
        fclose(logfile);
        logfile = NULL;
    }

    // HINT: for gprof you need an "exit()" call
    exit(0);
}

#ifdef __cplusplus
}  // extern "C"
#endif
