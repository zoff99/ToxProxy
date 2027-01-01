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

// HINT: lock this mutex to use NOTIFICATION__device_token, need_send_notification or notification_thread_stop.
//       they are shared between the main thread and the notification thread
static pthread_mutex_t notification_mutex = PTHREAD_MUTEX_INITIALIZER;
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

typedef struct DHT_node
{
    const char *ip;
    uint16_t port;
    const char key_hex[TOX_PUBLIC_KEY_SIZE * 2 + 1];
    unsigned char key_bin[TOX_PUBLIC_KEY_SIZE];
} DHT_node;

typedef enum LOGLEVEL
{
    LOGLEVEL_ERROR = 0,
    LOGLEVEL_WARN = 1,
    LOGLEVEL_INFO = 2,
    LOGLEVEL_DEBUG = 9,
} LOGLEVEL;

#define CURRENT_LOG_LEVEL LOGLEVEL_INFO // log everything including and (numerically) below the CURRENT_LOG_LEVEL
#define c_sleep(x) usleep_usec(1000*(x))
#define CLEAR(x) memset(&(x), 0, sizeof(x))


typedef enum CONTROL_PROXY_MESSAGE_TYPE
{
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

const char *my_owm_name = "ToxProxy";

#ifdef WRITE_MY_TOXID_TO_FILE
const char *my_toxid_filename_txt = "toxid.txt";
const char *my_toxid_filename_txt2 = "./db/toxid.txt";
#endif

const char *shell_cmd__onstart = "./scripts/on_start.sh 2> /dev/null";
const char *shell_cmd__ononline = "./scripts/on_online.sh 2> /dev/null";
const char *shell_cmd__onoffline = "./scripts/on_offline.sh 2> /dev/null";
uint32_t my_last_online_ts = 0;
// HINT: while the proxy is offline it bootstraps again every 30 seconds
#define BOOTSTRAP_AFTER_OFFLINE_SECS 30
// HINT: but the first time already 2 seconds after it went offline
#define BOOTSTRAP_FIRST_WAIT_SECS 2
TOX_CONNECTION my_connection_status = TOX_CONNECTION_NONE;

#define SYNC_TIMEOUT_SEC 3
typedef enum
{
    SYNC_IDLE,
    SYNC_RECEIVING
} SyncState;

SyncState g_sync_state = SYNC_IDLE;
time_t g_last_received_time = 0;

#define STALE_TIME_SECS (24 * 3600) // 24 hours in seconds

#define TWO_HOURS_IN_MILLIS (2 * 3600 * 1000) // 2 hours in millis

#define MAX_READ_FILE_SIZE (100 * 1024 * 1024) // never read files larger than 100 MiB into memory

const uint32_t tox_public_key_hex_size = TOX_PUBLIC_KEY_SIZE * 2 + 1;
const uint32_t tox_public_key_hex_size_without_null_termin = TOX_PUBLIC_KEY_SIZE * 2;
const uint32_t tox_address_hex_size_without_null_termin = TOX_ADDRESS_SIZE * 2;

const uint32_t tox_group_key_hex_size = TOX_GROUP_CHAT_ID_SIZE * 2 + 1;
const uint32_t tox_group_key_hex_size_without_null_termin = TOX_GROUP_CHAT_ID_SIZE * 2;

// HINT: this is set by the signal handler, and a signal handler may only write to variables of this type
volatile sig_atomic_t tox_loop_running = 1;
bool masterIsOnline = false;
#define PROXY_PORT_TOR_DEFAULT 9050
int use_tor = 0;

pthread_t notification_thread;
int notification_thread_stop = 1;
int need_send_notification = 0;

OrmaDatabase *o = NULL;

MidState *g_mid_state = NULL;

// functions defs ------------
void ping_push_service(void);
void ping_push_service_if_master_offline(const char *caller);
void on_group_id_received(const char *groupidhex);
// functions defs ------------


// *INDENT-OFF*
const char *name0_list[] = {
"Sophia", "Emma", "Olivia", "Isabella", "Ava", "Mia", "Emily", "Abigail", "Madison", "Elizabeth", "Charlotte", "Avery", "Sofia", "Chloe", "Ella", "Harper", "Amelia", "Aubrey", "Addison", "Evelyn", "Natalie", "Grace", "Hannah", "Zoey", "Victoria", "Lillian", "Lily", "Brooklyn", "Samantha", "Layla", "Zoe", "Audrey", "Leah", "Allison", "Anna", "Aaliyah", "Savannah", "Gabriella", "Camila", "Aria", "Kaylee", "Scarlett", "Hailey", "Arianna", "Riley", "Alexis", "Nevaeh", "Sarah", "Claire", "Sadie", "Peyton", "Aubree", "Serenity", "Ariana", "Genesis", "Penelope", "Alyssa", "Bella", "Taylor", "Alexa", "Kylie", "Mackenzie", "Caroline", "Kennedy", "Autumn", "Lucy", "Ashley", "Madelyn", "Violet", "Stella", "Brianna", "Maya", "Skylar", "Ellie", "Julia", "Sophie", "Katherine", "Mila", "Khloe", "Paisley", "Annabelle", "Alexandra", "Nora", "Melanie", "London", "Gianna", "Naomi", "Eva", "Faith", "Madeline", "Lauren", "Nicole", "Ruby", "Makayla", "Kayla", "Lydia", "Piper", "Sydney", "Jocelyn", "Morgan", "Kimberly", "Molly", "Jasmine", "Reagan", "Bailey", "Eleanor", "Alice", "Trinity", "Rylee", "Andrea", "Hadley", "Maria", "Brooke", "Mariah", "Isabelle", "Brielle", "Mya", "Quinn", "Vivian", "Natalia", "Mary", "Liliana", "Payton", "Lilly", "Eliana", "Jade", "Cora", "Paige", "Valentina", "Kendall", "Clara", "Elena", "Jordyn", "Kaitlyn", "Delilah", "Isabel", "Destiny", "Rachel", "Amy", "Mckenzie", "Gabrielle", "Brooklynn", "Katelyn", "Laila", "Aurora", "Ariel", "Angelina", "Aliyah", "Juliana", "Vanessa", "Adriana", "Ivy", "Lyla", "Sara", "Willow", "Reese", "Hazel", "Eden", "Elise", "Josephine", "Kinsley", "Ximena", "Jessica", "Londyn", "Makenzie", "Gracie", "Isla", "Michelle", "Valerie", "Kylee", "Melody", "Catherine", "Adalynn", "Jayla", "Alexia", "Valeria", "Adalyn", "Rebecca", "Izabella", "Alaina", "Margaret", "Alana", "Alivia", "Kate", "Luna", "Norah", "Kendra", "Summer", "Ryleigh", "Julianna", "Jennifer", "Lila", "Hayden", "Emery", "Stephanie", "Angela", "Fiona", "Daisy", "Presley", "Eliza", "Harmony", "Melissa", "Giselle", "Keira", "Kinley", "Alayna", "Alexandria", "Emilia", "Marley", "Arabella", "Emerson", "Adelyn", "Brynn", "Lola", "Leila", "Mckenna", "Aniyah", "Athena", "Genevieve", "Allie", "Gabriela", "Daniela", "Cecilia", "Rose", "Adrianna", "Callie", "Jenna", "Esther", "Haley", "Leilani", "Maggie", "Adeline", "Hope", "Jaylah", "Amaya", "Maci", "Ana", "Juliet", "Jacqueline", "Charlie", "Lucia", "Tessa", "Camille", "Katie", "Miranda", "Lexi", "Makenna", "Jada", "Delaney", "Cassidy", "Alina", "Georgia", "Iris", "Ashlyn", "Kenzie", "Megan", "Anastasia", "Paris", "Shelby", "Jordan", "Danielle", "Lilliana", "Sienna", "Teagan", "Josie", "Angel", "Parker", "Mikayla", "Brynlee", "Diana", "Chelsea", "Kathryn", "Erin", "Annabella", "Kaydence", "Lyric", "Arya", "Madeleine", "Kayleigh", "Vivienne", "Sabrina", "Cali", "Raelynn", "Leslie", "Kyleigh", "Ayla", "Nina", "Amber", "Daniella", "Finley", "Olive", "Miriam", "Dakota", "Elliana", "Juliette", "Noelle", "Alison", "Amanda", "Alessandra", "Evangeline", "Phoebe", "Bianca", "Christina", "Yaretzi", "Raegan", "Kelsey", "Lilah", "Fatima", "Kiara", "Elaina", "Cadence", "Nyla", "Addyson", "Giuliana", "Alondra", "Gemma", "Ashlynn", "Carly", "Kyla", "Alicia", "Adelaide", "Laura", "Allyson", "Charlee", "Nadia", "Mallory", "Heaven", "Cheyenne", "Ruth", "Tatum", "Lena", "Ainsley", "Amiyah", "Journey", "Malia", "Haylee", "Veronica", "Eloise", "Myla", "Mariana", "Jillian", "Joanna", "Madilyn", "Baylee", "Selena", "Briella", "Sierra", "Rosalie", "Gia", "Briana", "Talia", "Abby", "Heidi", "Annie", "Jane", "Maddison", "Kira", "Carmen", "Lucille", "Harley", "Macy", "Skyler", "Kali", "June", "Elsie", "Kamila", "Adelynn", "Arielle", "Kelly", "Scarlet", "Rylie", "Haven", "Marilyn", "Aubrie", "Kamryn", "Kara", "Hanna", "Averie", "Marissa", "Jayda", "Jazmine", "Camryn", "Everly", "Jazmin", "Lia", "Karina", "Maliyah", "Miley", "Bethany", "Mckinley", "Jayleen", "Esmeralda", "Macie", "Aleah", "Catalina", "Nayeli", "Daphne", "Janelle", "Camilla", "Madelynn", "Kyra", "Addisyn", "Aylin", "Julie", "Caitlyn", "Sloane", "Gracelyn", "Elle", "Helen", "Michaela", "Serena", "Lana", "Angelica", "Raelyn", "Nylah", "Karen", "Emely", "Bristol", "Sarai", "Alejandra", "Brittany", "Vera", "April", "Francesca", "Logan", "Rowan", "Skye", "Sasha", "Carolina", "Kassidy", "Miracle", "Ariella", "Tiffany", "Itzel", "Justice", "Ada", "Brylee", "Jazlyn", "Dahlia", "Julissa", "Kaelyn", "Savanna", "Kennedi", "Anya", "Viviana", "Cataleya", "Jayden", "Sawyer", "Holly", "Kaylie", "Blakely", "Kailey", "Jimena", "Melany", "Emmalyn", "Guadalupe", "Sage", "Annalise", "Cassandra", "Madisyn", "Anabelle", "Kaylin", "Amira", "Crystal", "Elisa", "Caitlin", "Lacey", "Rebekah", "Celeste", "Danna", "Marlee", "Gwendolyn", "Joselyn", "Karla", "Joy", "Audrina", "Janiyah", "Anaya", "Malaysia", "Annabel", "Kadence", "Zara", "Imani", "Maeve", "Priscilla", "Phoenix", "Aspen", "Katelynn", "Dylan", "Eve", "Jamie", "Lexie", "Jaliyah", "Kailyn", "Lilian", "Braelyn", "Angie", "Lauryn", "Cynthia", "Emersyn", "Lorelei", "Monica", "Alanna", "Brinley", "Sylvia", "Journee", "Nia", "Aniya", "Breanna", "Fernanda", "Lillie", "Amari", "Charley", "Lilyana", "Luciana", "Raven", "Kaliyah", "Emilee", "Anne", "Bailee", "Hallie", "Zariah", "Bridget", "Annika", "Gloria", "Zuri", "Madilynn", "Elsa", "Nova", "Kiley", "Johanna", "Liberty", "Rosemary", "Aleena", "Courtney", "Madalyn", "Aryanna", "Tatiana", "Angelique", "Harlow", "Leighton", "Hayley", "Skyla", "Kenley", "Tiana", "Dayana", "Evelynn", "Selah", "Helena", "Blake", "Virginia", "Cecelia", "Nathalie", "Jaycee", "Danica", "Dulce", "Gracelynn", "Ember", "Evie", "Anika", "Emilie", "Erica", "Tenley", "Anabella", "Liana", "Cameron", "Braylee", "Aisha", "Charleigh", "Hattie", "Leia", "Lindsey", "Marie", "Regina", "Isis", "Alyson", "Anahi", "Elyse", "Felicity", "Jaelyn", "Amara", "Natasha", "Samara", "Lainey", "Daleyza", "Miah", "Melina", "River", "Amani", "Aileen", "Jessie", "Whitney", "Beatrice", "Caylee", "Greta", "Jaelynn", "Milan", "Millie", "Lea", "Marina", "Kaylynn", "Kenya", "Mariam", "Amelie", "Kaia", "Maleah", "Ally", "Colette", "Elisabeth", "Dallas", "Erika", "Karlee", "Alayah", "Alani", "Farrah", "Bria", "Madalynn", "Mikaela", "Adelina", "Amina", "Cara", "Jaylynn", "Leyla", "Nataly", "Braelynn", "Kiera", "Laylah", "Paislee", "Desiree", "Malaya", "Azalea", "Kensley", "Shiloh", "Brenda", "Lylah", "Addilyn", "Amiya", "Amya", "Maia", "Irene", "Ryan", "Jasmin", "Linda", "Adele", "Matilda", "Emelia", "Emmy", "Juniper", "Saige", "Ciara", "Estrella", "Jaylee", "Jemma", "Meredith", "Myah", "Rosa", "Teresa", "Yareli", "Kimber", "Madyson", "Claudia", "Maryam", "Zoie", "Kathleen", "Mira", "Paityn", "Isabela", "Perla", "Sariah", "Sherlyn", "Paola", "Shayla", "Winter", "Mae", "Simone", "Laney", "Pearl", "Ansley", "Jazlynn", "Patricia", "Aliana", "Brenna", "Armani", "Giana", "Lindsay", "Natalee", "Lailah", "Siena", "Nancy", "Raquel", "Willa", "Lilianna", "Frances", "Halle", "Janessa", "Kynlee", "Tori", "Leanna", "Bryanna", "Ellen", "Alma", "Lizbeth", "Wendy", "Chaya", "Christine", "Elianna", "Mabel", "Clarissa", "Kassandra", "Mollie", "Charli", "Diamond", "Kristen", "Coraline", "Mckayla", "Ariah", "Arely", "Blair", "Edith", "Joslyn", "Hailee", "Jaylene", "Chanel", "Alia", "Reyna", "Casey", "Clare", "Dana", "Alena", "Averi", "Alissa", "Demi", "Aiyana", "Leona", "Kailee", "Karsyn", "Kallie", "Taryn", "Corinne", "Rayna", "Asia", "Jaylin", "Noemi", "Carlee", "Abbigail", "Aryana", "Ayleen", "Eileen", "Livia", "Lillianna", "Mara", "Danika", "Mina", "Aliya", "Paloma", "Aimee", "Kaya", "Kora", "Tabitha", "Denise", "Hadassah", "Kayden", "Monroe", "Briley", "Celia", "Sandra", "Elaine", "Hana", "Jolie", "Kristina", "Myra", "Milana", "Lisa", "Renata", "Zariyah", "Adrienne", "America", "Emmalee", "Zaniyah", "Celine", "Cherish", "Jaida", "Kimora", "Mariyah", "Avah", "Nola", "Iliana", "Chana", "Cindy", "Janiya", "Carolyn", "Marisol", "Maliah", "Galilea", "Kiana", "Milania", "Alaya", "Bryn", "Emory", "Lorelai", "Jocelynn", "Yamileth", "Martha", "Jenny", "Keyla", "Alyvia", "Wren", "Dorothy", "Jordynn", "Amirah", "Nathaly", "Taliyah", "Zaria", "Deborah", "Elin", "Rylan", "Aubrianna", "Yasmin", "Julianne", "Zion", "Roselyn", "Salma", "Ivanna", "Joyce", "Paulina", "Lilith", "Saniyah", "Janae", "Aubrielle", "Ayanna", "Henley", "Sutton", "Aurelia", "Lesly", "Remi", "Britney", "Heather", "Barbara", "Bryleigh", "Emmalynn", "Kaitlynn", "Elliot", "Milena", "Susan", "Ariyah", "Kyndall", "Paula", "Thalia", "Aubri", "Kaleigh", "Tegan", "Yaritza", "Angeline", "Mercy", "Kairi", "Kourtney", "Krystal", "Carla", "Carter", "Mercedes", "Alannah", "Lina", "Sonia", "Kenia", "Everleigh", "Ivory", "Sloan", "Abril", "Alisha", "Katalina", "Carlie", "Lara", "Laurel", "Scarlette", "Carley", "Dixie", "Miya", "Micah", "Regan", "Samiyah", "Charlize", "Sharon", "Rosie", "Aviana", "Aleigha", "Gwyneth", "Sky", "Estella", "Hadlee", "Luz", "Patience", "Temperance", "Ingrid", "Raina", "Libby", "Jurnee", "Zahra", "Belen", "Jewel", "Anabel", "Marianna", "Renee", "Rory", "Elliott", "Karlie", "Saylor", "Deanna", "Freya", "Lilia", "Marjorie", "Sidney", "Tara", "Azaria", "Campbell", "Kai", "Ann", "Destinee", "Ariya", "Lilyanna", "Avianna", "Macey", "Shannon", "Lennon", "Saniya", "Haleigh", "Jolene", "Liv", "Oakley", "Esme", "Hunter", "Aliza", "Amalia", "Annalee", "Evalyn", "Giavanna", "Karis", "Kaylen", "Rayne", "Audriana", "Emerie", "Giada", "Harlee", "Kori", "Margot", "Abrielle", "Ellison", "Gwen", "Moriah", "Wynter", "Alisson", "Belinda", "Cristina", "Lillyana", "Neriah", "Rihanna", "Tamia", "Rivka", "Annabell", "Araceli", "Ayana", "Emmaline", "Giovanna", "Kylah", "Kailani", "Karissa", "Nahla", "Zainab", "Devyn", "Karma", "Marleigh", "Meadow", "India", "Kaiya", "Sarahi", "Audrianna", "Natalya", "Bayleigh", "Estelle", "Kaidence", "Kaylyn", "Magnolia", "Princess", "Avalyn", "Ireland", "Jayde", "Roxanne", "Alaysia", "Amia", "Astrid", "Karly", "Dalilah", "Makena", "Penny", "Ryann", "Charity", "Judith", "Kenna", "Tess", "Tinley", "Collins", "Noah", "Liam", "Jacob", "Mason", "William", "Ethan", "Michael", "Alexander", "Jayden", "Daniel", "Elijah", "Aiden", "James", "Benjamin", "Matthew", "Jackson", "Logan", "David", "Anthony", "Joseph", "Joshua", "Andrew", "Lucas", "Gabriel", "Samuel", "Christopher", "John", "Dylan", "Isaac", "Ryan", "Nathan", "Carter", "Caleb", "Luke", "Christian", "Hunter", "Henry", "Owen", "Landon", "Jack", "Wyatt", "Jonathan", "Eli", "Isaiah", "Sebastian", "Jaxon", "Julian", "Brayden", "Gavin", "Levi", "Aaron", "Oliver", "Jordan", "Nicholas", "Evan", "Connor", "Charles", "Jeremiah", "Cameron", "Adrian", "Thomas", "Robert", "Tyler", "Colton", "Austin", "Jace", "Angel", "Dominic", "Josiah", "Brandon", "Ayden", "Kevin", "Zachary", "Parker", "Blake", "Jose", "Chase", "Grayson", "Jason", "Ian", "Bentley", "Adam", "Xavier", "Cooper", "Justin", "Nolan", "Hudson", "Easton", "Jase", "Carson", "Nathaniel", "Jaxson", "Kayden", "Brody", "Lincoln", "Luis", "Tristan", "Damian", "Camden", "Juan", "Vincent", "Bryson", "Ryder", "Asher", "Carlos", "Jesus", "Micah", "Maxwell", "Mateo", "Alex", "Max", "Leo", "Elias", "Cole", "Miles", "Silas", "Bryce", "Eric", "Brantley", "Sawyer", "Declan", "Braxton", "Kaiden", "Colin", "Timothy", "Santiago", "Antonio", "Giovanni", "Hayden", "Diego", "Leonardo", "Bryan", "Miguel", "Roman", "Jonah", "Steven", "Ivan", "Kaleb", "Wesley", "Richard", "Jaden", "Victor", "Ezra", "Joel", "Edward", "Jayce", "Aidan", "Preston", "Greyson", "Brian", "Kaden", "Ashton", "Alan", "Patrick", "Kyle", "Riley", "George", "Jesse", "Jeremy", "Marcus", "Harrison", "Jude", "Weston", "Ryker", "Alejandro", "Jake", "Axel", "Grant", "Maddox", "Theodore", "Emmanuel", "Cayden", "Emmett", "Brady", "Bradley", "Gael", "Malachi", "Oscar", "Abel", "Tucker", "Jameson", "Caden", "Abraham", "Mark", "Sean", "Ezekiel", "Kenneth", "Gage", "Everett", "Kingston", "Nicolas", "Zayden", "King", "Bennett", "Calvin", "Avery", "Tanner", "Paul", "Kai", "Maximus", "Rylan", "Luca", "Graham", "Omar", "Derek", "Jayceon", "Jorge", "Peter", "Peyton", "Devin", "Collin", "Andres", "Jaiden", "Cody", "Zane", "Amir", "Corbin", "Francisco", "Xander", "Eduardo", "Conner", "Javier", "Jax", "Myles", "Griffin", "Iker", "Garrett", "Damien", "Simon", "Zander", "Seth", "Travis", "Charlie", "Cristian", "Trevor", "Zion", "Lorenzo", "Dean", "Gunner", "Chance", "Elliot", "Lukas", "Cash", "Elliott", "Israel", "Manuel", "Josue", "Jasper", "Keegan", "Finn", "Spencer", "Stephen", "Fernando", "Ricardo", "Mario", "Jeffrey", "Shane", "Clayton", "Reid", "Erick", "Cesar", "Paxton", "Martin", "Raymond", "Judah", "Trenton", "Johnny", "Andre", "Tyson", "Beau", "Landen", "Caiden", "Maverick", "Dominick", "Troy", "Kyler", "Hector", "Cruz", "Beckett", "Johnathan", "Donovan", "Edwin", "Kameron", "Marco", "Drake", "Edgar", "Holden", "Rafael", "Dante", "Jaylen", "Emiliano", "Waylon", "Andy", "Alexis", "Rowan", "Felix", "Drew", "Emilio", "Gregory", "Karter", "Brooks", "Dallas", "Lane", "Anderson", "Jared", "Skyler", "Angelo", "Shawn", "Aden", "Erik", "Dalton", "Fabian", "Sergio", "Milo", "Louis", "Titus", "Kendrick", "Braylon", "August", "Dawson", "Reed", "Emanuel", "Arthur", "Jett", "Leon", "Brendan", "Frank", "Marshall", "Emerson", "Desmond", "Derrick", "Colt", "Karson", "Messiah", "Zaiden", "Braden", "Amari", "Roberto", "Romeo", "Joaquin", "Malik", "Walter", "Brennan", "Pedro", "Knox", "Nehemiah", "Julius", "Grady", "Allen", "Ali", "Archer", "Kamden", "Dakota", "Maximiliano", "Ruben", "Quinn", "Barrett", "Tate", "Corey", "Adan", "Braylen", "Marcos", "Remington", "Phillip", "Kason", "Major", "Kellan", "Cohen", "Walker", "Gideon", "Taylor", "River", "Jayson", "Brycen", "Abram", "Cade", "Matteo", "Dillon", "Damon", "Dexter", "Kolton", "Phoenix", "Noel", "Brock", "Porter", "Philip", "Enrique", "Leland", "Ty", "Esteban", "Danny", "Jay", "Gerardo", "Keith", "Kellen", "Gunnar", "Armando", "Zachariah", "Orion", "Ismael", "Colby", "Pablo", "Ronald", "Atticus", "Trey", "Quentin", "Ryland", "Kash", "Raul", "Enzo", "Julio", "Darius", "Rodrigo", "Landyn", "Donald", "Bruce", "Jakob", "Kade", "Ari", "Keaton", "Albert", "Muhammad", "Rocco", "Solomon", "Rhett", "Cason", "Jaime", "Scott", "Chandler", "Mathew", "Maximilian", "Russell", "Dustin", "Ronan", "Tony", "Cyrus", "Jensen", "Hugo", "Saul", "Trent", "Deacon", "Davis", "Colten", "Malcolm", "Mohamed", "Devon", "Izaiah", "Randy", "Ibrahim", "Jerry", "Prince", "Tristen", "Alec", "Chris", "Dennis", "Clark", "Gustavo", "Mitchell", "Rory", "Jamison", "Leonel", "Finnegan", "Pierce", "Nash", "Kasen", "Khalil", "Darren", "Moses", "Issac", "Adriel", "Lawrence", "Braydon", "Jaxton", "Alberto", "Justice", "Curtis", "Larry", "Warren", "Zayne", "Yahir", "Jimmy", "Uriel", "Finley", "Nico", "Thiago", "Armani", "Jacoby", "Jonas", "Rhys", "Casey", "Tobias", "Frederick", "Jaxen", "Kobe", "Franklin", "Ricky", "Talon", "Ace", "Marvin", "Alonzo", "Arjun", "Jalen", "Alfredo", "Moises", "Sullivan", "Francis", "Case", "Brayan", "Alijah", "Arturo", "Lawson", "Raylan", "Mekhi", "Nikolas", "Carmelo", "Byron", "Nasir", "Reece", "Royce", "Sylas", "Ahmed", "Mauricio", "Beckham", "Roy", "Payton", "Raiden", "Korbin", "Maurice", "Ellis", "Aarav", "Johan", "Gianni", "Kayson", "Aldo", "Arian", "Isaias", "Jamari", "Kristopher", "Uriah", "Douglas", "Kane", "Milan", "Skylar", "Dorian", "Tatum", "Wade", "Cannon", "Quinton", "Bryant", "Toby", "Dane", "Sam", "Moshe", "Asa", "Mohammed", "Joe", "Kieran", "Roger", "Channing", "Daxton", "Ezequiel", "Orlando", "Matias", "Malakai", "Nathanael", "Zackary", "Boston", "Ahmad", "Dominik", "Lance", "Alvin", "Conor", "Odin", "Cullen", "Mohammad", "Deandre", "Benson", "Gary", "Blaine", "Carl", "Sterling", "Nelson", "Kian", "Salvador", "Luka", "Nikolai", "Nixon", "Niko", "Bowen", "Kyrie", "Brenden", "Callen", "Vihaan", "Luciano", "Terry", "Demetrius", "Raphael", "Ramon", "Xzavier", "Amare", "Rohan", "Reese", "Quincy", "Eddie", "Noe", "Yusuf", "London", "Hayes", "Jefferson", "Matthias", "Kelvin", "Terrance", "Madden", "Bentlee", "Layne", "Harvey", "Sincere", "Kristian", "Julien", "Melvin", "Harley", "Emmitt", "Neil", "Rodney", "Winston", "Hank", "Ayaan", "Ernesto", "Jeffery", "Alessandro", "Lucian", "Rex", "Wilson", "Mathias", "Memphis", "Princeton", "Santino", "Jon", "Tripp", "Lewis", "Trace", "Dax", "Eden", "Joey", "Nickolas", "Neymar", "Bruno", "Marc", "Crosby", "Cory", "Kendall", "Abdullah", "Allan", "Davion", "Hamza", "Soren", "Brentley", "Jasiah", "Edison", "Harper", "Tommy", "Morgan", "Zain", "Flynn", "Roland", "Theo", "Chad", "Lee", "Bobby", "Rayan", "Samson", "Brett", "Kylan", "Branson", "Bronson", "Ray", "Arlo", "Lennox", "Stanley", "Zechariah", "Kareem", "Micheal", "Reginald", "Alonso", "Casen", "Guillermo", "Leonard", "Augustus", "Tomas", "Billy", "Conrad", "Aryan", "Makai", "Elisha", "Westin", "Otto", "Adonis", "Jagger", "Keagan", "Dayton", "Leonidas", "Kyson", "Brodie", "Alden", "Aydin", "Valentino", "Harry", "Willie", "Yosef", "Braeden", "Marlon", "Terrence", "Lamar", "Shaun", "Aron", "Blaze", "Layton", "Duke", "Legend", "Jessie", "Terrell", "Clay", "Dwayne", "Felipe", "Kamari", "Gerald", "Kody", "Kole", "Maxim", "Omari", "Chaim", "Crew", "Lionel", "Vicente", "Bo", "Sage", "Rogelio", "Jermaine", "Gauge", "Will", "Emery", "Giovani", "Ronnie", "Elian", "Hendrix", "Javon", "Rayden", "Alexzander", "Ben", "Camron", "Jamarion", "Kolby", "Remy", "Jamal", "Urijah", "Jaydon", "Kyree", "Ariel", "Braiden", "Cassius", "Triston", "Jerome", "Junior", "Landry", "Wayne", "Killian", "Jamie", "Davian", "Lennon", "Samir", "Oakley", "Rene", "Ronin", "Tristian", "Darian", "Giancarlo", "Jadiel", "Amos", "Eugene", "Mayson", "Vincenzo", "Alfonso", "Brent", "Cain", "Callan", "Leandro", "Callum", "Darrell", "Atlas", "Fletcher", "Jairo", "Jonathon", "Kenny", "Tyrone", "Adrien", "Markus", "Thaddeus", "Zavier", "Marcel", "Marquis", "Misael", "Abdiel", "Draven", "Ishaan", "Lyric", "Ulises", "Jamir", "Marcelo", "Davin", "Bodhi", "Justus", "Mack", "Rudy", "Cedric", "Craig", "Frankie", "Javion", "Maxton", "Deshawn", "Jair", "Duncan", "Hassan", "Gibson", "Isiah", "Cayson", "Darwin", "Kale", "Kolten", "Lucca", "Kase", "Konner", "Konnor", "Randall", "Azariah", "Stefan", "Enoch", "Kymani", "Dominique", "Maximo", "Van", "Forrest", "Alvaro", "Gannon", "Jordyn", "Rolando", "Sonny", "Brice", "Coleman", "Yousef", "Aydan", "Ean", "Johnathon", "Quintin", "Semaj", "Cristopher", "Harlan", "Vaughn", "Zeke", "Axton", "Damion", "Jovanni", "Fisher", "Heath", "Ramiro", "Seamus", "Vance", "Yael", "Jadon", "Kamdyn", "Rashad", "Camdyn", "Jedidiah", "Santos", "Steve", "Chace", "Marley", "Brecken", "Kamryn", "Valentin", "Dilan", "Mike", "Krish", "Salvatore", "Brantlee", "Gilbert", "Turner", "Camren", "Franco", "Hezekiah", "Zaid", "Anders", "Deangelo", "Harold", "Joziah", "Mustafa", "Emory", "Jamar", "Reuben", "Royal", "Zayn", "Arnav", "Bently", "Gavyn", "Ares", "Ameer", "Juelz", "Rodolfo", "Titan", "Bridger", "Briggs", "Cortez", "Blaise", "Demarcus", "Rey", "Hugh", "Benton", "Giovanny", "Tristin", "Aidyn", "Jovani", "Jaylin", "Jorden", "Kaeden", "Clinton", "Efrain", "Kingsley", "Makhi", "Aditya", "Teagan", "Jericho", "Kamron", "Xavi", "Ernest", "Kaysen", "Zaire", "Deon", "Foster", "Lochlan", "Gilberto", "Gino", "Izayah", "Maison", "Miller", "Antoine", "Garrison", "Rylee", "Cristiano", "Dangelo", "Keenan", "Stetson", "Truman", "Brysen", "Jaycob", "Kohen", "Augustine", "Castiel", "Langston", "Magnus", "Osvaldo", "Reagan", "Sidney", "Tyree", "Yair", "Deegan", "Kalel", "Todd", "Alfred", "Anson", "Apollo", "Rowen", "Santana", "Ephraim", "Houston", "Jayse", "Leroy", "Pierre", "Tyrell", "Camryn", "Grey", "Yadiel", "Aaden", "Corban", "Denzel", "Jordy", "Kannon", "Branden", "Brendon", "Brenton", "Dario", "Jakobe", "Lachlan", "Thatcher", "Immanuel", "Camilo", "Davon", "Graeme", "Rocky", "Broderick", "Clyde", "Darien",
};
const int num_entries_name0_list = sizeof(name0_list) / sizeof(name0_list[0]);

const char *name1_list[] = {
"Smith", "Johnson", "Williams", "Brown", "Jones", "Miller", "Davis", "Garcia", "Rodriguez", "Wilson", "Martinez", "Anderson", "Taylor", "Thomas", "Hernandez", "Moore", "Martin", "Jackson", "Thompson", "White", "Lopez", "Lee", "Gonzalez", "Harris", "Clark", "Lewis", "Robinson", "Walker", "Perez", "Hall", "Young", "Allen", "Sanchez", "Wright", "King", "Scott", "Green", "Baker", "Adams", "Nelson", "Hill", "Ramirez", "Campbell", "Mitchell", "Roberts", "Carter", "Phillips", "Evans", "Turner", "Torres", "Parker", "Collins", "Edwards", "Stewart", "Flores", "Morris", "Nguyen", "Murphy", "Rivera", "Cook", "Rogers", "Morgan", "Peterson", "Cooper", "Reed", "Bailey", "Bell", "Gomez", "Kelly", "Howard", "Ward", "Cox", "Diaz", "Richardson", "Wood", "Watson", "Brooks", "Bennett", "Gray", "James", "Reyes", "Cruz", "Hughes", "Price", "Myers", "Long", "Foster", "Sanders", "Ross", "Morales", "Powell", "Sullivan", "Russell", "Ortiz", "Jenkins", "Gutierrez", "Perry", "Butler", "Barnes", "Fisher", "Henderson", "Coleman", "Simmons", "Patterson", "Jordan", "Reynolds", "Hamilton", "Graham", "Kim", "Gonzales", "Alexander", "Ramos", "Wallace", "Griffin", "West", "Cole", "Hayes", "Chavez", "Gibson", "Bryant", "Ellis", "Stevens", "Murray", "Ford", "Marshall", "Owens", "Mcdonald", "Harrison", "Ruiz", "Kennedy", "Wells", "Alvarez", "Woods", "Mendoza", "Castillo", "Olson", "Webb", "Washington", "Tucker", "Freeman", "Burns", "Henry", "Vasquez", "Snyder", "Simpson", "Crawford", "Jimenez", "Porter", "Mason", "Shaw", "Gordon", "Wagner", "Hunter", "Romero", "Hicks", "Dixon", "Hunt", "Palmer", "Robertson", "Black", "Holmes", "Stone", "Meyer", "Boyd", "Mills", "Warren", "Fox", "Rose", "Rice", "Moreno", "Schmidt", "Patel", "Ferguson", "Nichols", "Herrera", "Medina", "Ryan", "Fernandez", "Weaver", "Daniels", "Stephens", "Gardner", "Payne", "Kelley", "Dunn", "Pierce", "Arnold", "Tran", "Spencer", "Peters", "Hawkins", "Grant", "Hansen", "Castro", "Hoffman", "Hart", "Elliott", "Cunningham", "Knight", "Bradley", "Carroll", "Hudson", "Duncan", "Armstrong", "Berry", "Andrews", "Johnston", "Ray", "Lane", "Riley", "Carpenter", "Perkins", "Aguilar", "Silva", "Richards", "Willis", "Matthews", "Chapman", "Lawrence", "Garza", "Vargas", "Watkins", "Wheeler", "Larson", "Carlson", "Harper", "George", "Greene", "Burke", "Guzman", "Morrison", "Munoz", "Jacobs", "Obrien", "Lawson", "Franklin", "Lynch", "Bishop", "Carr", "Salazar", "Austin", "Mendez", "Gilbert", "Jensen", "Williamson", "Montgomery", "Harvey", "Oliver", "Howell", "Dean", "Hanson", "Weber", "Garrett", "Sims", "Burton", "Fuller", "Soto", "Mccoy", "Welch", "Chen", "Schultz", "Walters", "Reid", "Fields", "Walsh", "Little", "Fowler", "Bowman", "Davidson", "May", "Day", "Schneider", "Newman", "Brewer", "Lucas", "Holland", "Wong", "Banks", "Santos", "Curtis", "Pearson", "Delgado", "Valdez", "Pena", "Rios", "Douglas", "Sandoval", "Barrett", "Hopkins", "Keller", "Guerrero", "Stanley", "Bates", "Alvarado", "Beck", "Ortega", "Wade", "Estrada", "Contreras", "Barnett", "Caldwell", "Santiago", "Lambert", "Powers", "Chambers", "Nunez", "Craig", "Leonard", "Lowe", "Rhodes", "Byrd", "Gregory", "Shelton", "Frazier", "Becker", "Maldonado", "Fleming", "Vega", "Sutton", "Cohen", "Jennings", "Parks", "Mcdaniel", "Watts", "Barker", "Norris", "Vaughn", "Vazquez", "Holt", "Schwartz", "Steele", "Benson", "Neal", "Dominguez", "Horton", "Terry", "Wolfe", "Hale", "Lyons", "Graves", "Haynes", "Miles", "Park", "Warner", "Padilla", "Bush", "Thornton", "Mccarthy", "Mann", "Zimmerman", "Erickson", "Fletcher", "Mckinney", "Page", "Dawson", "Joseph", "Marquez", "Reeves", "Klein", "Espinoza", "Baldwin", "Moran", "Love", "Robbins", "Higgins", "Ball", "Cortez", "Le", "Griffith", "Bowen", "Sharp", "Cummings", "Ramsey", "Hardy", "Swanson", "Barber", "Acosta", "Luna", "Chandler", "Blair", "Daniel", "Cross", "Simon", "Dennis", "Oconnor", "Quinn", "Gross", "Navarro", "Moss", "Fitzgerald", "Doyle", "Mclaughlin", "Rojas", "Rodgers", "Stevenson", "Singh", "Yang", "Figueroa", "Harmon", "Newton", "Paul", "Manning", "Garner", "Mcgee", "Reese", "Francis", "Burgess", "Adkins", "Goodman", "Curry", "Brady", "Christensen", "Potter", "Walton", "Goodwin", "Mullins", "Molina", "Webster", "Fischer", "Campos", "Avila", "Sherman", "Todd", "Chang", "Blake", "Malone", "Wolf", "Hodges", "Juarez", "Gill", "Farmer", "Hines", "Gallagher", "Duran", "Hubbard", "Cannon", "Miranda", "Wang", "Saunders", "Tate", "Mack", "Hammond", "Carrillo", "Townsend", "Wise", "Ingram", "Barton", "Mejia", "Ayala", "Schroeder", "Hampton", "Rowe", "Parsons", "Frank", "Waters", "Strickland", "Osborne", "Maxwell", "Chan", "Deleon", "Norman", "Harrington", "Casey", "Patton", "Logan", "Bowers", "Mueller", "Glover", "Floyd", "Hartman", "Buchanan", "Cobb", "French", "Kramer", "Mccormick", "Clarke", "Tyler", "Gibbs", "Moody", "Conner", "Sparks", "Mcguire", "Leon", "Bauer", "Norton", "Pope", "Flynn", "Hogan", "Robles", "Salinas", "Yates", "Lindsey", "Lloyd", "Marsh", "Mcbride", "Owen", "Solis", "Pham", "Lang", "Pratt", "Lara", "Brock", "Ballard", "Trujillo", "Shaffer", "Drake", "Roman", "Aguirre", "Morton", "Stokes", "Lamb", "Pacheco", "Patrick", "Cochran", "Shepherd", "Cain", "Burnett", "Hess", "Li", "Cervantes", "Olsen", "Briggs", "Ochoa", "Cabrera", "Velasquez", "Montoya", "Roth", "Meyers", "Cardenas", "Fuentes", "Weiss", "Hoover", "Wilkins", "Nicholson", "Underwood", "Short", "Carson", "Morrow", "Colon", "Holloway", "Summers", "Bryan", "Petersen", "Mckenzie", "Serrano", "Wilcox", "Carey", "Clayton", "Poole", "Calderon", "Gallegos", "Greer", "Rivas", "Guerra", "Decker", "Collier", "Wall", "Whitaker", "Bass", "Flowers", "Davenport", "Conley", "Houston", "Huff", "Copeland", "Hood", "Monroe", "Massey", "Roberson", "Combs", "Franco", "Larsen", "Pittman", "Randall", "Skinner", "Wilkinson", "Kirby", "Cameron", "Bridges", "Anthony", "Richard", "Kirk", "Bruce", "Singleton", "Mathis", "Bradford", "Boone", "Abbott", "Charles", "Allison", "Sweeney", "Atkinson", "Horn", "Jefferson", "Rosales", "York", "Christian", "Phelps", "Farrell", "Castaneda", "Nash", "Dickerson", "Bond", "Wyatt", "Foley", "Chase", "Gates", "Vincent", "Mathews", "Hodge", "Garrison", "Trevino", "Villarreal", "Heath", "Dalton", "Valencia", "Callahan", "Hensley", "Atkins", "Huffman", "Roy", "Boyer", "Shields", "Lin", "Hancock", "Grimes", "Glenn", "Cline", "Delacruz", "Camacho", "Dillon", "Parrish", "Oneill", "Melton", "Booth", "Kane", "Berg", "Harrell", "Pitts", "Savage", "Wiggins", "Brennan", "Salas", "Marks", "Russo", "Sawyer", "Baxter", "Golden", "Hutchinson", "Liu", "Walter", "Mcdowell", "Wiley", "Rich", "Humphrey", "Johns", "Koch", "Suarez", "Hobbs", "Beard", "Gilmore", "Ibarra", "Keith", "Macias", "Khan", "Andrade", "Ware", "Stephenson", "Henson", "Wilkerson", "Dyer", "Mcclure", "Blackwell", "Mercado", "Tanner", "Eaton", "Clay", "Barron", "Beasley", "Oneal", "Preston", "Small", "Wu", "Zamora", "Macdonald", "Vance", "Snow", "Mcclain", "Stafford", "Orozco", "Barry", "English", "Shannon", "Kline", "Jacobson", "Woodard", "Huang", "Kemp", "Mosley", "Prince", "Merritt", "Hurst", "Villanueva", "Roach", "Nolan", "Lam", "Yoder", "Mccullough", "Lester", "Santana", "Valenzuela", "Winters", "Barrera", "Leach", "Orr", "Berger", "Mckee", "Strong", "Conway", "Stein", "Whitehead", "Bullock", "Escobar", "Knox", "Meadows", "Solomon", "Velez", "Odonnell", "Kerr", "Stout", "Blankenship", "Browning", "Kent", "Lozano", "Bartlett", "Pruitt", "Buck", "Barr", "Gaines", "Durham", "Gentry", "Mcintyre", "Sloan", "Melendez", "Rocha", "Herman", "Sexton", "Moon", "Hendricks", "Rangel", "Stark", "Lowery", "Hardin", "Hull", "Sellers", "Ellison", "Calhoun", "Gillespie", "Mora", "Knapp", "Mccall", "Morse", "Dorsey", "Weeks", "Nielsen", "Livingston", "Leblanc", "Mclean", "Bradshaw", "Glass", "Middleton", "Buckley", "Schaefer", "Frost", "Howe", "House", "Mcintosh", "Ho", "Pennington", "Reilly", "Hebert", "Mcfarland", "Hickman", "Noble", "Spears", "Conrad", "Arias", "Galvan", "Velazquez", "Huynh", "Frederick", "Randolph", "Cantu", "Fitzpatrick", "Mahoney", "Peck", "Villa", "Michael", "Donovan", "Mcconnell", "Walls", "Boyle", "Mayer", "Zuniga", "Giles", "Pineda", "Pace", "Hurley", "Mays", "Mcmillan", "Crosby", "Ayers", "Case", "Bentley", "Shepard", "Everett", "Pugh", "David", "Mcmahon", "Dunlap", "Bender", "Hahn", "Harding", "Acevedo", "Raymond", "Blackburn", "Duffy", "Landry", "Dougherty", "Bautista", "Shah", "Potts", "Arroyo", "Valentine", "Meza", "Gould", "Vaughan", "Fry", "Rush", "Avery", "Herring", "Dodson", "Clements", "Sampson", "Tapia", "Bean", "Lynn", "Crane", "Farley", "Cisneros", "Benton", "Ashley", "Mckay", "Finley", "Best", "Blevins", "Friedman", "Moses", "Sosa", "Blanchard", "Huber", "Frye", "Krueger", "Bernard", "Rosario", "Rubio", "Mullen", "Benjamin", "Haley", "Chung", "Moyer", "Choi", "Horne", "Yu", "Woodward", "Ali", "Nixon", "Hayden", "Rivers", "Estes", "Mccarty", "Richmond", "Stuart", "Maynard", "Brandt", "Oconnell", "Hanna", "Sanford", "Sheppard", "Church", "Burch", "Levy", "Rasmussen", "Coffey", "Ponce", "Faulkner", "Donaldson", "Schmitt", "Novak", "Costa", "Montes", "Booker", "Cordova", "Waller", "Arellano", "Maddox", "Mata", "Bonilla", "Stanton", "Compton", "Kaufman", "Dudley", "Mcpherson", "Beltran", "Dickson", "Mccann", "Villegas", "Proctor", "Hester", "Cantrell", "Daugherty", "Cherry", "Bray", "Davila", "Rowland", "Levine", "Madden", "Spence", "Good", "Irwin", "Werner", "Krause", "Petty", "Whitney", "Baird", "Hooper", "Pollard", "Zavala", "Jarvis", "Holden", "Haas", "Hendrix", "Mcgrath", "Bird", "Lucero", "Terrell", "Riggs", "Joyce", "Mercer", "Rollins", "Galloway", "Duke", "Odom", "Andersen", "Downs", "Hatfield", "Benitez", "Archer", "Huerta", "Travis", "Mcneil", "Hinton", "Zhang", "Hays", "Mayo", "Fritz", "Branch", "Mooney", "Ewing", "Ritter", "Esparza", "Frey", "Braun", "Gay", "Riddle", "Haney", "Kaiser", "Holder", "Chaney", "Mcknight", "Gamble", "Vang", "Cooley", "Carney", "Cowan", "Forbes", "Ferrell", "Davies", "Barajas", "Shea", "Osborn", "Bright", "Cuevas", "Bolton", "Murillo", "Lutz", "Duarte", "Kidd", "Key", "Cooke",
};
const int num_entries_name1_list = sizeof(name1_list) / sizeof(name1_list[0]);
// *INDENT-ON*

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

    if (msg == NULL || strlen(msg) < 1)
    {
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

    switch (level)
    {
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
            if (level > 2)
            {
                buffer[28] = 'D';
            }
            else
            {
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

        if (logfile)
        {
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

    switch (level)
    {
        case TOX_LOG_LEVEL_INFO:
            log_level = LOGLEVEL_INFO;
            break;

        case TOX_LOG_LEVEL_WARNING:
            log_level = LOGLEVEL_WARN;
            break;

        case TOX_LOG_LEVEL_ERROR:
            log_level = LOGLEVEL_ERROR;
            break;

        default:
            // HINT: TOX_LOG_LEVEL_TRACE and TOX_LOG_LEVEL_DEBUG
            log_level = LOGLEVEL_DEBUG;
            break;
    }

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

/*
 * Run one or more SQL statements, and write "description" and the result into the log.
 */
static void run_sql(const char *description, const char *sql)
{
    dbg(LOGLEVEL_INFO, "%s", description);
    CSORMA_GENERIC_RESULT res1 = OrmaDatabase_run_multi_sql(o, (const uint8_t *)sql);
    dbg(LOGLEVEL_INFO, "res1: %d", res1);
}

void my_custom_schema_upgrade_callback(uint32_t old_version, uint32_t new_version)
{
    printf("STUB: schema upgrade from %d to %d\n", old_version, new_version);

    if (new_version == 1)
    {
        run_sql("creating table: Group",
                "CREATE TABLE IF NOT EXISTS \"Group\" ("
                "      \"groupid\" TEXT,    "
                "      \"is_silent\" BOOLEAN,    "
                "      \"last_update_timestamp\" INTEGER,    "
                "      PRIMARY KEY(\"groupid\")    "
                "    );    ");
        run_sql("creating table: Friend",
                "CREATE TABLE IF NOT EXISTS \"Friend\" ("
                "      \"pubkey\" TEXT,    "
                "      \"is_master\" BOOLEAN,    "
                "      \"is_silent\" BOOLEAN,    "
                "      \"last_update_timestamp\" INTEGER,    "
                "      PRIMARY KEY(\"pubkey\")    "
                "    );    ");
        run_sql("creating table: Lov",
                "CREATE TABLE IF NOT EXISTS \"Lov\" ("
                "      \"key\" TEXT,    "
                "      \"value\" TEXT,    "
                "      PRIMARY KEY(\"key\")    "
                "    );    ");
        run_sql("creating table: Message",
                "CREATE TABLE IF NOT EXISTS \"Message\" ("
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
                ");");

        run_sql("creating table: Group_message",
                "CREATE TABLE IF NOT EXISTS \"Group_message\" ("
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
                ");");
        run_sql("creating table: Self",
                "CREATE TABLE IF NOT EXISTS \"Self\" ("
                "  \"toxid\" TEXT,"
                "  \"master_pubkey\" TEXT,"
                "  PRIMARY KEY(\"toxid\")"
                ");");

        // =================================================================================
        run_sql("db version: 1",
                "INSERT into \"Lov\" (key, value) values ('db_version', '1')");
        run_sql("db version: 1",
                "update \"Lov\" set value='1' where key='db_version'");
        // =================================================================================

        run_sql("creating indexes",
                "CREATE INDEX IF NOT EXISTS \"index_last_update_timestamp_on_Friend\" ON Friend (last_update_timestamp);"
                "CREATE INDEX IF NOT EXISTS \"index_timstamp_recv_on_Message\" ON Message (timstamp_recv);"
                "CREATE INDEX IF NOT EXISTS \"index_timstamp_recv_on_Group_message\" ON Group_message (timstamp_recv);"
                "CREATE INDEX IF NOT EXISTS \"index_message_hashid_on_Message\" ON Message (message_hashid);"
                "CREATE INDEX IF NOT EXISTS \"index_message_hashid_on_Group_message\" ON Group_message (message_hashid);"
                "CREATE INDEX IF NOT EXISTS \"index_last_update_timestamp_on_Group\" ON \"Group\" (last_update_timestamp);");
    }
    else if (new_version == 2)
    {
        run_sql("alter table: Group",
                "ALTER TABLE \"Group\" ADD COLUMN missed_sync_count INTEGER DEFAULT '0';"
                "ALTER TABLE \"Group\" ADD COLUMN sync_seen INTEGER DEFAULT '0';");

        run_sql("db version: 2",
                "update \"Lov\" set value='2' where key='db_version'");
    }
    else if (new_version == 3)
    {
        run_sql("alter table: Friend",
                "ALTER TABLE \"Friend\" ADD COLUMN missed_sync_count INTEGER DEFAULT '0';"
                "ALTER TABLE \"Friend\" ADD COLUMN sync_seen INTEGER DEFAULT '0';");

        run_sql("db version: 3",
                "update \"Lov\" set value='3' where key='db_version'");
    }
}

static void create_db()
{
    dbg(LOGLEVEL_INFO, "CSORMA version: %s", csorma_get_version());
    dbg(LOGLEVEL_INFO, "CSORMA SQLite version: %s", csorma_get_sqlite_version());
    const char *db_dir = save_dir;
    const char *db_filename = dbfilename;
    o = OrmaDatabase_init((uint8_t *)db_dir, strlen(db_dir), (uint8_t *)db_filename, strlen(db_filename));

    if (o == NULL)
    {
        // HINT: nothing works without the database
        dbg(LOGLEVEL_ERROR, "could not open the database %s%s. STOP NOW", db_dir, db_filename);
        fprintf(stderr, "could not open the database %s%s\n", db_dir, db_filename);
        exit(131);
    }

    OrmaDatabase_set_schema_upgrade_callback(my_custom_schema_upgrade_callback);
    OrmaDatabase_do_schema_upgrade(o, ORMA_TARGET_DB_SCHEMA);
}

static void update_all_friends_sync_seen_zero_in_db()
{
    Friend *f = orma_updateFriend(o->db);

    if (f == NULL)
    {
        return;
    }

    int64_t affected_rows = f->sync_seenSet(f, (int32_t)0)->execute(f);
    dbg(LOGLEVEL_INFO, "update_all_friends_sync_seen_zero_in_db: affected rows: %d", (int)affected_rows);
}

static void update_friend_sync_seen_in_db(const char *pubkeyhex, const uint32_t len)
{
    Friend *f = orma_updateFriend(o->db);

    if (f == NULL)
    {
        return;
    }

    int64_t affected_rows = f->sync_seenSet(f, (int32_t)1)->
                            pubkeyEq(f, csc(pubkeyhex, len))->execute(f);
    dbg(LOGLEVEL_INFO, "update_friend_sync_seen_in_db: affected rows: %d", (int)affected_rows);
}

void db_mark_friend_as_seen(const char *pubkeyhex)
{
    // Mark the friend as present in this specific sync session
    update_friend_sync_seen_in_db(pubkeyhex, tox_public_key_hex_size_without_null_termin);
}

static void add_group_to_db(const char *groupidhex, const uint32_t len)
{
    Group *g = orma_new_Group(o->db);

    if (g == NULL)
    {
        return;
    }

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

    if (g == NULL)
    {
        return;
    }

    int64_t affected_rows3 = g->sync_seenSet(g, (int32_t)0)->execute(g);
    dbg(LOGLEVEL_INFO, "update_all_groups_sync_seen_zero_in_db: affected rows: %d", (int)affected_rows3);
}

static void update_group_sync_seen_in_db(const char *groupidhex, const uint32_t len)
{
    Group *g = orma_updateGroup(o->db);

    if (g == NULL)
    {
        return;
    }

    int64_t affected_rows3 = g->sync_seenSet(g, (int32_t)1)->
                             groupidEq(g, csc(groupidhex, len))->execute(g);
    dbg(LOGLEVEL_INFO, "update_group_sync_seen_in_db: affected rows: %d", (int)affected_rows3);
}

static void update_group_timestamp_in_db(const char *groupidhex, const uint32_t len, const uint32_t ts)
{
    Group *g = orma_updateGroup(o->db);

    if (g == NULL)
    {
        return;
    }

    int64_t affected_rows3 = g->last_update_timestampSet(g, (int64_t)ts)->
                             groupidEq(g, csc(groupidhex, len))->execute(g);
    dbg(LOGLEVEL_DEBUG, "update_group_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void default_group_timestamp_in_db()
{
    Group *g = orma_updateGroup(o->db);

    if (g == NULL)
    {
        return;
    }

    int64_t affected_rows3 = g->last_update_timestampSet(g, (int64_t)1)->
                             last_update_timestampIsNull(g)->execute(g);
    dbg(LOGLEVEL_INFO, "default_group_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void add_friend_to_db(const char *pubkeyhex, const uint32_t len, const bool is_master)
{
    Friend *f = orma_new_Friend(o->db);

    if (f == NULL)
    {
        return;
    }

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

/*
 * return: true if the friend has a row in the Friend table
 */
static bool friend_is_in_db(const char *pubkeyhex, const uint32_t len)
{
    Friend *f = orma_selectFromFriend(o->db);

    if (f == NULL)
    {
        return false;
    }

    return (f->pubkeyEq(f, csc(pubkeyhex, len))->count(f) > 0);
}

static void update_friend_timestamp_in_db(const char *pubkeyhex, const uint32_t len, const uint32_t ts)
{
    Friend *f = orma_updateFriend(o->db);

    if (f == NULL)
    {
        return;
    }

    int64_t affected_rows3 = f->last_update_timestampSet(f, (int64_t)ts)->
                             pubkeyEq(f, csc(pubkeyhex, len))->execute(f);
    dbg(LOGLEVEL_DEBUG, "update_friend_timestamp_in_db: affected rows: %d", (int)affected_rows3);
}

static void default_friends_timestamp_in_db()
{
    Friend *f = orma_updateFriend(o->db);

    if (f == NULL)
    {
        return;
    }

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

void usleep_usec(uint64_t usec)
{
    struct timespec ts;
    ts.tv_sec = usec / 1000000;
    ts.tv_nsec = (usec % 1000000) * 1000;
    nanosleep(&ts, NULL);
}

/*
 * Convert bytes into an uppercase hex string with a NULL terminator.
 * "hex_size" is the size of the "hex" buffer, it must be at least (2 * bin_size) + 1.
 * If the buffer is too small, "hex" is set to an empty string.
 */
void bin2upHex(const uint8_t *bin, uint32_t bin_size, char *hex, uint32_t hex_size)
{
    if ((hex == NULL) || (hex_size < 1))
    {
        return;
    }

    // HINT: sodium_bin2hex() stops the whole program if the hex buffer is too small
    if ((bin == NULL) || ((uint64_t)hex_size < (((uint64_t)bin_size * 2) + 1)))
    {
        hex[0] = '\0';
        return;
    }

    sodium_bin2hex(hex, hex_size, bin, bin_size);

    for (size_t i = 0; hex[i] != '\0'; i++)
    {
        hex[i] = (char)toupper((unsigned char)hex[i]);
    }
}

/*
 * Create a database string with the uppercase hex text of some bytes.
 *
 * return: the new string, or NULL if there is not enough memory
 */
static csorma_s *bin_to_hex_csb(const uint8_t *bin, size_t bin_size)
{
    const size_t hex_size = (bin_size * 2) + 1;
    char *hex = calloc(1, hex_size);

    if (hex == NULL)
    {
        return NULL;
    }

    bin2upHex(bin, (uint32_t)bin_size, hex, (uint32_t)hex_size);
    csorma_s *result = csb(hex);
    free(hex);
    return result;
}

/*
 * return: the value (0 to 15) of one hex digit, or -1 if the character is not a hex digit
 */
static int hex_digit_value(char c)
{
    if ((c >= '0') && (c <= '9'))
    {
        return c - '0';
    }

    if ((c >= 'A') && (c <= 'F'))
    {
        return 10 + (c - 'A');
    }

    if ((c >= 'a') && (c <= 'f'))
    {
        return 10 + (c - 'a');
    }

    return -1;
}

/*
 * Convert a hex string (upper or lower case) into bytes.
 * "hex" must have exactly 2 hex digits for every byte of "bin", so "bin" can never overflow.
 *
 * return: true on success. false if the length is wrong or a character is not a hex digit
 */
static bool hex_to_bin(const char *hex, size_t hex_len, uint8_t *bin, size_t bin_size)
{
    if ((hex == NULL) || (bin == NULL) || (bin_size == 0) || (hex_len != (bin_size * 2)))
    {
        return false;
    }

    for (size_t i = 0; i < bin_size; i++)
    {
        const int high = hex_digit_value(hex[2 * i]);
        const int low = hex_digit_value(hex[(2 * i) + 1]);

        if ((high < 0) || (low < 0))
        {
            return false;
        }

        bin[i] = (uint8_t)((high << 4) | low);
    }

    return true;
}

/*
 * Run one of the optional helper scripts. It is no error when the script is missing or fails.
 */
static void run_shell_cmd(const char *cmd)
{
    const int result = system(cmd);
    (void)result;
}

void on_start()
{
    run_shell_cmd(shell_cmd__onstart);
}

void on_online()
{
    run_shell_cmd(shell_cmd__ononline);
}

void on_offline()
{
    run_shell_cmd(shell_cmd__onoffline);

    // if we go offline, bootstrap again soon. maybe we can go online faster
    // HINT: all values here are in seconds. the timestamp is set into the past, so that only
    //       BOOTSTRAP_FIRST_WAIT_SECS are left until offline_bootstrap_is_due() says yes
    const uint32_t now = timestamp_now();

    if (now > BOOTSTRAP_AFTER_OFFLINE_SECS)
    {
        // give 2 seconds to go online by itself, otherwise we bootstrap again
        my_last_online_ts = now - (BOOTSTRAP_AFTER_OFFLINE_SECS - BOOTSTRAP_FIRST_WAIT_SECS);
    }
}

/*
 * "now" is the current time in seconds, see timestamp_now().
 *
 * return: true if the proxy is offline, and the last bootstrap (or the last time it was online)
 *         is more than BOOTSTRAP_AFTER_OFFLINE_SECS seconds ago
 */
static bool offline_bootstrap_is_due(uint32_t now)
{
    if (my_connection_status != TOX_CONNECTION_NONE)
    {
        return false;
    }

    return ((my_last_online_ts + BOOTSTRAP_AFTER_OFFLINE_SECS) < now);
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

/*
 * HINT: a signal can interrupt the program anywhere, even in the middle of printf() or malloc().
 *       so nothing else than setting the flag is allowed here. the main loop checks the flag.
 */
void sigint_handler(int signo)
{
    if (signo == SIGINT)
    {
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

    if (n > 1)
    {
        size_t i;

        for (i = n - 1; i > 0; i--)
        {
            size_t j = (unsigned int)(drand48() * (i + 1));
            int t = array[j];
            array[j] = array[i];
            array[i] = t;
        }
    }

#endif
}

/*
 * return: the name of a bootstrap error code, for the log
 */
static const char *bootstrap_error_name(TOX_ERR_BOOTSTRAP error)
{
    switch (error)
    {
        case TOX_ERR_BOOTSTRAP_OK:
            return "TOX_ERR_BOOTSTRAP_OK";

        case TOX_ERR_BOOTSTRAP_NULL:
            return "TOX_ERR_BOOTSTRAP_NULL";

        case TOX_ERR_BOOTSTRAP_BAD_HOST:
            return "TOX_ERR_BOOTSTRAP_BAD_HOST";

        case TOX_ERR_BOOTSTRAP_BAD_PORT:
            return "TOX_ERR_BOOTSTRAP_BAD_PORT";

        default:
            return "unknown error";
    }
}

/*
 * Connect to the given nodes, in random order.
 * With add_as_tcp_relay == 1 the nodes are also used as TCP relays.
 */
void bootstap_nodes(Tox *tox, DHT_node nodes[], int number_of_nodes, int add_as_tcp_relay)
{
    if (number_of_nodes < 1)
    {
        return;
    }

    int *random_order_nodenums = calloc((size_t)number_of_nodes, sizeof(int));

    if (random_order_nodenums == NULL)
    {
        return;
    }

    for (int j = 0; j < number_of_nodes; j++)
    {
        random_order_nodenums[j] = j;
    }

    shuffle(random_order_nodenums, (size_t)number_of_nodes);

    for (int j = 0; j < number_of_nodes; j++)
    {
        DHT_node *node = &nodes[random_order_nodenums[j]];

        if (!hex_to_bin(node->key_hex, strlen(node->key_hex), node->key_bin, sizeof(node->key_bin)))
        {
            dbg(LOGLEVEL_WARN, "bootstrap:%s %d has no valid public key, node is not used", node->ip, node->port);
            continue;
        }

        TOX_ERR_BOOTSTRAP error = TOX_ERR_BOOTSTRAP_OK;
        bool res = tox_bootstrap(tox, node->ip, node->port, node->key_bin, &error);
        dbg(LOGLEVEL_DEBUG, "bootstrap:%s %d res=%d error=%s", node->ip, node->port, (int)res, bootstrap_error_name(error));

        if (add_as_tcp_relay == 1)
        {
            error = TOX_ERR_BOOTSTRAP_OK;
            res = tox_add_tcp_relay(tox, node->ip, node->port, node->key_bin, &error); // use also as TCP relay
            dbg(LOGLEVEL_DEBUG, "add_tcp_relay:%s %d res=%d error=%s", node->ip, node->port, (int)res, bootstrap_error_name(error));
        }
        else
        {
            dbg(LOGLEVEL_DEBUG, "Not adding any TCP relays");
        }
    }

    free(random_order_nodenums);
}

void bootstrap(Tox *tox)
{
    // HINT: astyle does not touch the 2 node tables, so their columns stay aligned
    // *INDENT-OFF*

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

    // *INDENT-ON*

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

    if (s == NULL)
    {
        return;
    }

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

    if (l == NULL)
    {
        return;
    }

    int64_t affected_rows3 = l->valueSet(l, csb(token_str))->keyEq(l, csb(LOV_KEY_PUSHTOKEN))->execute(l);

    if (affected_rows3 < 1)
    {
        {
            Lov *p = orma_new_Lov(o->db);

            if (p == NULL)
            {
                return;
            }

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

/*
 * Load the push notification token from the database into NOTIFICATION__device_token.
 */
void read_token_from_db()
{
    // sqltoken
    Lov *p = orma_selectFromLov(o->db);

    if (p == NULL)
    {
        return;
    }

    LovList *pl = p->keyEq(p, csb(LOV_KEY_PUSHTOKEN))->toList(p);

    if (pl == NULL)
    {
        return;
    }

    // HINT: only the first entry is used
    if ((pl->items > 0) && (pl->l[0]->value->l > 2))
    {
        const csorma_s *value = pl->l[0]->value;
        // HINT: allocate 1 more byte for a NULL terminator in any case
        char *new_token = calloc(1, value->l + 1);

        if (new_token != NULL)
        {
            memcpy(new_token, value->s, value->l);

            // HINT: the notification thread reads the token, so it must not be changed while that thread uses it
            pthread_mutex_lock(&notification_mutex);
            free(NOTIFICATION__device_token);
            NOTIFICATION__device_token = new_token;
            pthread_mutex_unlock(&notification_mutex);
        }
    }

    orma_free_LovList(pl);
}

/*
 * Copy the public key of the master (as hex string) from the database into "public_key_hex".
 * "public_key_hex" stays an empty string if there is no master yet, or if the key does not fit.
 */
static void get_master_pubkey_hex(char *public_key_hex, size_t public_key_hex_size)
{
    if ((public_key_hex == NULL) || (public_key_hex_size < 1))
    {
        return;
    }

    public_key_hex[0] = '\0';

    Self *s = orma_selectFromSelf(o->db);

    if (s == NULL)
    {
        return;
    }

    SelfList *sl = s->toList(s);

    if (sl == NULL)
    {
        return;
    }

    // HINT: there is only 1 row in the Self table
    if (sl->items > 0)
    {
        const csorma_s *master_pubkey = sl->l[0]->master_pubkey;

        if ((master_pubkey != NULL) && (master_pubkey->s != NULL))
        {
            const size_t len = strlen((const char *)master_pubkey->s);

            if ((len > 1) && (len < public_key_hex_size))
            {
                memcpy(public_key_hex, master_pubkey->s, len);
                public_key_hex[len] = '\0';
            }
        }
    }

    orma_free_SelfList(sl);
}

bool is_master(const char *public_key_hex)
{
    Self *s2 = orma_selectFromSelf(o->db);

    if (s2 == NULL)
    {
        return false;
    }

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

    char master_public_key_hex[TOX_PUBLIC_KEY_SIZE * 2 + 1];
    CLEAR(master_public_key_hex);
    get_master_pubkey_hex(master_public_key_hex, sizeof(master_public_key_hex));

    uint8_t master_public_key_bin[TOX_PUBLIC_KEY_SIZE];

    if (!hex_to_bin(master_public_key_hex, strlen(master_public_key_hex), master_public_key_bin,
                    sizeof(master_public_key_bin)))
    {
        return -3;
    }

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

void friend_request_cb(Tox *tox, const uint8_t *public_key, const uint8_t *message, size_t UNUSED(length),
                       void *UNUSED(user_data))
{
    char public_key_hex[tox_public_key_hex_size];
    CLEAR(public_key_hex);
    bin2upHex(public_key, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

    size_t friends = tox_self_get_friend_list_size(tox);

    if (friends == 0)
    {
        // add first friend as master for this proxy
        dbg(LOGLEVEL_INFO, "add first friend as master for this proxy");
        add_master(public_key_hex);
        tox_friend_add_norequest(tox, public_key, NULL);
        add_friend_to_db(public_key_hex, tox_public_key_hex_size_without_null_termin, true);
        updateToxSavedata(tox);
    }
    else
    {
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
            uint32_t ts_sec = timestamp_now();
            uint32_t timestamp_unix = ts_sec;
            uint32_t timestamp_unix_buf = 0;
            xnet_pack_u32((uint8_t *)&timestamp_unix_buf, timestamp_unix);

            const char *msg = "_"; // default message text for msgV3 ACK message
            uint8_t *message_str_v3 = (uint8_t *)calloc(1,
                                      (size_t)(strlen(msg) + TOX_MSGV3_GUARD + TOX_MSGV3_MSGID_LENGTH + TOX_MSGV3_TIMESTAMP_LENGTH));

            if (message_str_v3)
            {
                uint8_t *position = message_str_v3;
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

void friendlist_onConnectionChange(Tox *tox, uint32_t friend_number, TOX_CONNECTION connection_status,
                                   void *UNUSED(user_data))
{

    dbg(LOGLEVEL_DEBUG, "friendlist_onConnectionChange:*READY*:friendnum=%d %d", (int) friend_number,
        (int) connection_status);

    if (is_master_friendnumber(tox, friend_number))
    {
        if (connection_status != TOX_CONNECTION_NONE)
        {
            dbg(LOGLEVEL_INFO, "master is online, send him all cached unsent messages");
            masterIsOnline = true;
        }
        else
        {
            dbg(LOGLEVEL_INFO, "master went offline, don't send him any more messages.");
            masterIsOnline = false;
        }
    }
}

void self_connection_status_cb(Tox *UNUSED(tox), TOX_CONNECTION connection_status, void *UNUSED(user_data))
{
    switch (connection_status)
    {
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
    if (!is_master_friendnumber(tox, friend_number))
    {
        uint8_t *f_name = get_friend_name(tox, friend_number);

        if (f_name)
        {
            dbg(LOGLEVEL_DEBUG, "received conference invite from somebody who's not master!:fnum=%d:fname=%s", friend_number,
                (char *)f_name);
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

    if (res == false)
    {
        dbg(LOGLEVEL_WARN, "received conference text message from peer without pubkey?");
        return;
    }
    else
    {
        char public_key_hex[tox_public_key_hex_size];
        CLEAR(public_key_hex);
        bin2upHex(public_key_bin, tox_public_key_size(), public_key_hex, tox_public_key_hex_size);

        if (is_master(public_key_hex))
        {
            dbg(LOGLEVEL_DEBUG, "received conference text message from master");
        }
        else
        {
            uint8_t conference_id_buffer[TOX_CONFERENCE_ID_SIZE + 1];
            CLEAR(conference_id_buffer);
            bool res2 = tox_conference_get_id(tox, conference_number, conference_id_buffer);

            if (res2 == false)
            {
                dbg(LOGLEVEL_WARN, "conference id unknown?");
                return;
            }
            else
            {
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

void friend_sync_message_v2_cb(Tox *UNUSED(tox), uint32_t UNUSED(friend_number), const uint8_t *UNUSED(message),
                               size_t UNUSED(length))
{
    dbg(LOGLEVEL_DEBUG, "enter friend_sync_message_v2_cb");
}

/*
 * Save a message in the database. send_sync_msgs() sends it to the master later.
 *
 * sender_public_key_bin   who has sent the message, TOX_PUBLIC_KEY_SIZE bytes
 * raw_message             the msgV2 data of the message
 * mtype                   TOX_FILE_KIND_MESSAGEV2_SEND, TOX_FILE_KIND_MESSAGEV2_ANSWER or TOX_FILE_KIND_MESSAGEV2_ALTER
 * msg_id_hex              the id of the message, as hex string
 *
 * return: true if the message is saved
 */
static bool save_message_for_master(const uint8_t *sender_public_key_bin, const uint8_t *raw_message,
                                    size_t raw_message_len, uint32_t mtype, const char *msg_id_hex)
{
    char sender_public_key_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
    CLEAR(sender_public_key_hex);
    bin2upHex(sender_public_key_bin, TOX_PUBLIC_KEY_SIZE, sender_public_key_hex, sizeof(sender_public_key_hex));

    // HINT: the master gets a "sync message". that is the message of the friend, wrapped together with the sender
    uint32_t wrapped_len = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
    uint8_t *wrapped_message = calloc(1, wrapped_len);

    if (wrapped_message == NULL)
    {
        return false;
    }

    uint8_t sync_id[TOX_PUBLIC_KEY_SIZE];
    CLEAR(sync_id);

    if (!tox_messagev2_sync_wrap(raw_message_len, sender_public_key_bin, mtype,
                                 raw_message, 987, 775, wrapped_message, sync_id))
    {
        free(wrapped_message);
        return false;
    }

    char sync_id_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
    CLEAR(sync_id_hex);
    bin2upHex(sync_id, TOX_PUBLIC_KEY_SIZE, sync_id_hex, sizeof(sync_id_hex));

    Message *gm = orma_new_Message(o->db);

    if (gm == NULL)
    {
        free(wrapped_message);
        return false;
    }

    gm->pubkey = csb(sender_public_key_hex);
    gm->datahex = bin_to_hex_csb(raw_message, raw_message_len);
    gm->wrappeddatahex = bin_to_hex_csb(wrapped_message, wrapped_len);
    gm->timstamp_recv = timestamp_now();
    gm->mtype = mtype;
    gm->message_hashid = csb(msg_id_hex);
    gm->message_sync_hashid = csb(sync_id_hex);
    int64_t inserted_id = orma_insertIntoMessage(gm);
    orma_free_Message(gm);
    free(wrapped_message);

    dbg(LOGLEVEL_DEBUG, "save_message_for_master: mtype=%d msg_id=%s inserted id: %lld", (int)mtype, msg_id_hex,
        (long long)inserted_id);
    return (inserted_id >= 0);
}

void friend_read_receipt_message_v2_cb(Tox *tox, uint32_t friend_number, uint32_t ts_sec, const uint8_t *msgid)
{
    if (msgid == NULL)
    {
        return;
    }

    char msgid_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
    CLEAR(msgid_hex);
    bin2upHex(msgid, TOX_PUBLIC_KEY_SIZE, msgid_hex, sizeof(msgid_hex));

    dbg(LOGLEVEL_DEBUG, "enter friend_read_receipt_message_v2_cb:msgid=%s", msgid_hex);

    // HINT: delete group messages for that incoming receipt, if any
    Group_message *p = orma_deleteFromGroup_message(o->db);

    if (p == NULL)
    {
        return;
    }

    int64_t affected_rows2 = p->message_sync_hashidEq(p, csb(msgid_hex))->execute(p);
    dbg(LOGLEVEL_DEBUG, "deleteFromGroup_message: affected rows: %d", (int)affected_rows2);

    if (affected_rows2 > 0)
    {
        return;
    }

    // HINT: delete messages for that incoming receipt, if any
    Message *m = orma_deleteFromMessage(o->db);

    if (m == NULL)
    {
        return;
    }

    int64_t affected_rows3 = m->message_sync_hashidEq(m, csb(msgid_hex))->execute(m);
    dbg(LOGLEVEL_DEBUG, "deleteFromMessage: affected rows: %d", (int)affected_rows3);

    if (affected_rows3 > 0)
    {
        return;
    }

    // HINT: nothing was deleted. so it is a receipt (ACK) of a friend for the master, save it for the master
    uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);

    if (!tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL))
    {
        return;
    }

    uint32_t raw_message_len = tox_messagev2_size(0, TOX_FILE_KIND_MESSAGEV2_ANSWER, 0);
    uint8_t *raw_message_data = calloc(1, raw_message_len);

    if (raw_message_data == NULL)
    {
        return;
    }

    // HINT: tox_messagev2_wrap() wants a buffer that it may change, so give it a copy of the id
    uint8_t msgid_copy[TOX_PUBLIC_KEY_SIZE];
    memcpy(msgid_copy, msgid, TOX_PUBLIC_KEY_SIZE);

    if (tox_messagev2_wrap(0, TOX_FILE_KIND_MESSAGEV2_ANSWER, 0, NULL, ts_sec, 0, raw_message_data, msgid_copy))
    {
        save_message_for_master(public_key_bin, raw_message_data, raw_message_len, TOX_FILE_KIND_MESSAGEV2_ANSWER, msgid_hex);
    }

    free(raw_message_data);
}

/*
 * The master controls the proxy with text messages:
 *   "fp:" + public key as hex    add the owner of this public key as friend
 *   "DELETE_EVERYTHING"          delete the data of the proxy and stop it
 * Any other text is ignored.
 */
static void handle_text_command_from_master(Tox *tox, const uint8_t *raw_message, size_t raw_message_len)
{
    const char *add_friend_prefix = "fp:";
    const char *kill_switch_command = "DELETE_EVERYTHING";

    // HINT: 1 more byte than needed, so that the text always ends with a NULL byte
    char *text = calloc(1, raw_message_len + 1);

    if (text == NULL)
    {
        return;
    }

    // HINT: when this fails the text stays empty, and an empty text is no command
    uint32_t text_length = 0;
    tox_messagev2_get_message_text(raw_message, (uint32_t)raw_message_len, false, 0, (uint8_t *)text, &text_length);

    const bool is_add_friend = (strlen(text) == (strlen(add_friend_prefix) + tox_public_key_hex_size))
                               && (strncmp(text, add_friend_prefix, strlen(add_friend_prefix)) == 0);
    const bool is_kill_switch = (strcmp(text, kill_switch_command) == 0);

    if (is_add_friend)
    {
        const char *public_key_hex = text + strlen(add_friend_prefix);
        uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];

        if (hex_to_bin(public_key_hex, TOX_PUBLIC_KEY_SIZE * 2, public_key_bin, sizeof(public_key_bin)))
        {
            tox_friend_add_norequest(tox, public_key_bin, NULL);
            add_friend_to_db(public_key_hex, tox_public_key_hex_size_without_null_termin, false);
            updateToxSavedata(tox);
        }
    }

    free(text);

    if (is_kill_switch)
    {
        killSwitch();
    }
}

/*
 * A text message has arrived.
 * From the master it is a command for the proxy.
 * From a friend of the master it is saved, and later sent to the master.
 */
void friend_message_v2_cb(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len)
{
    dbg(LOGLEVEL_DEBUG, "enter friend_message_v2_cb");

    // HINT: the raw message starts with the id of the message and a timestamp. it can not be shorter than that
    if ((raw_message == NULL)
            || (raw_message_len < tox_messagev2_size(0, TOX_FILE_KIND_MESSAGEV2_SEND, 0))
            || (raw_message_len > TOX_MAX_FILETRANSFER_SIZE_MSGV2))
    {
        return;
    }

    if (is_master_friendnumber(tox, friend_number))
    {
        handle_text_command_from_master(tox, raw_message, raw_message_len);
        return;
    }

    uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);

    if (!tox_friend_get_public_key(tox, friend_number, public_key_bin, NULL))
    {
        return;
    }

    uint8_t msg_id[TOX_PUBLIC_KEY_SIZE];
    memcpy(msg_id, raw_message, TOX_PUBLIC_KEY_SIZE);
    char msg_id_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
    CLEAR(msg_id_hex);
    bin2upHex(msg_id, TOX_PUBLIC_KEY_SIZE, msg_id_hex, sizeof(msg_id_hex));

    ping_push_service_if_master_offline("friend_message_v2_cb");

    if (!save_message_for_master(public_key_bin, raw_message, raw_message_len, TOX_FILE_KIND_MESSAGEV2_SEND, msg_id_hex))
    {
        // no receipt, so the friend will send it again later
        return;
    }

    // send back an ACK, that toxproxy has received the message
    tox_util_friend_send_msg_receipt_v2(tox, friend_number, msg_id, 0);
}

/*
 * A friend of the master has sent something that belongs to an older message.
 * It is saved like a normal message and later sent to the master.
 *
 * caller   name of the calling function, for the log
 */
static void save_edit_for_master(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len,
                                 const char *caller)
{
    dbg(LOGLEVEL_DEBUG, "enter %s", caller);

    // HINT: the raw message starts with the id of the edit
    if ((raw_message == NULL) || (raw_message_len < TOX_PUBLIC_KEY_SIZE)
            || (raw_message_len > TOX_MAX_FILETRANSFER_SIZE_MSGV2))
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

    if (m == NULL)
    {
        return;
    }

    int64_t already_saved = m->message_hashidEq(m, csb(msg_id_str))->pubkeyEq(m, csb(public_key_hex))->count(m);

    if (already_saved == 0)
    {
        if (!save_message_for_master(public_key_bin, raw_message, raw_message_len, TOX_FILE_KIND_MESSAGEV2_ALTER, msg_id_str))
        {
            // no receipt, so the friend will send it again later
            return;
        }

        // HINT: only for a new edit, not when the friend sends the same edit again
        ping_push_service_if_master_offline(caller);
    }

    tox_util_friend_send_msg_receipt_v2(tox, friend_number, msg_id, 0);
}

/*
 * A friend of the master has edited (corrected) one of his older messages.
 */
void friend_correct_message_v2_cb(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len)
{
    save_edit_for_master(tox, friend_number, raw_message, raw_message_len, "friend_correct_message_v2_cb");
}

/*
 * A friend of the master has sent a reaction (an emoji) to a message, or has removed it.
 * ToxProxy does not look at the emoji, the app of the master does that.
 */
void friend_reaction_v2_cb(Tox *tox, uint32_t friend_number, const uint8_t *raw_message, size_t raw_message_len)
{
    save_edit_for_master(tox, friend_number, raw_message, raw_message_len, "friend_reaction_v2_cb");
}

// HINT: packets with this id belong to toxutil (CAP_PACKET_ID in toxutil.c), they are ignored here
#define TOXUTIL_CAPABILITIES_PACKET_ID 170

/*
 * The master has sent the push notification token (an URL) of his app. Byte 0 is the packet id, the rest is the token.
 */
static void handle_notification_token_packet(const uint8_t *data, size_t length)
{
    if ((length <= NOTI__device_token_min_len) || (length >= NOTI__device_token_max_len))
    {
        return;
    }

    // HINT: the token has (length - 1) bytes, and 1 more byte is needed for the NULL terminator
    char *token = calloc(1, length);

    if (token == NULL)
    {
        return;
    }

    memcpy(token, (data + 1), (length - 1));

    dbg(LOGLEVEL_DEBUG, "CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN: %s", token);
    fprintf(stderr, "received token:%s\n", token);
    add_token(token);
    free(token);
    read_token_from_db();
}

/*
 * The master has sent the public key of one of his friends. The proxy adds that friend, so it can get his messages.
 */
static void handle_friend_pubkey_packet(Tox *tox, const uint8_t *data, size_t length)
{
    if (length != (TOX_PUBLIC_KEY_SIZE + 1))
    {
        dbg(LOGLEVEL_WARN, "received ControlProxyMessageType_pubKey message with wrong size");
        return;
    }

    const uint8_t *public_key = data + 1;
    tox_friend_add_norequest(tox, public_key, NULL);
    updateToxSavedata(tox);

    char public_key_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
    CLEAR(public_key_hex);
    bin2upHex(public_key, TOX_PUBLIC_KEY_SIZE, public_key_hex, sizeof(public_key_hex));

    // HINT: a new friend has no row in the database yet. without a row he could never be
    //       removed again, when the master does not send him anymore (see remove_old_friends)
    Tox_Err_Friend_By_Public_Key error = TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK;
    tox_friend_by_public_key(tox, public_key, &error);

    if ((error == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK)
            && (!friend_is_in_db(public_key_hex, tox_public_key_hex_size_without_null_termin)))
    {
        add_friend_to_db(public_key_hex, tox_public_key_hex_size_without_null_termin, false);
    }

    update_friend_timestamp_in_db(public_key_hex, tox_public_key_hex_size_without_null_termin, timestamp_now());
    dbg(LOGLEVEL_DEBUG, "added friend of my master (norequest) with pubkey: %s", public_key_hex);

    // Mark this friend as seen in the current sync session
    db_mark_friend_as_seen(public_key_hex);

    // HINT: in a sync the master sends his groups first and then his friends. the sync must not
    //       end while the friends are still coming in, or they would count as missing.
    //       a friend key does NOT start a sync: the apps also send a single key when one friend
    //       comes online, and that must not make all other friends and groups look missing
    if (g_sync_state == SYNC_RECEIVING)
    {
        g_last_received_time = time(NULL);
    }
}

/*
 * The master has sent the id of one of his groups. It is used to find groups that the master has left.
 */
static void handle_group_id_packet(const uint8_t *data, size_t length)
{
    if (length != (TOX_GROUP_CHAT_ID_SIZE + 1))
    {
        dbg(LOGLEVEL_WARN, "received ControlProxyMessageType_groupId message with wrong size");
        return;
    }

    const uint8_t *group_id = data + 1;
    char group_id_hex[(TOX_GROUP_CHAT_ID_SIZE * 2) + 1];
    CLEAR(group_id_hex);
    bin2upHex(group_id, TOX_GROUP_CHAT_ID_SIZE, group_id_hex, sizeof(group_id_hex));
    update_group_timestamp_in_db(group_id_hex, tox_group_key_hex_size_without_null_termin, timestamp_now());
    dbg(LOGLEVEL_DEBUG, "update group timestamp of groupid: %s", group_id_hex);
    on_group_id_received(group_id_hex);
}

/*
 * The master controls the proxy with lossless packets. Byte 0 is the type of the packet.
 * Packets from anybody else are ignored.
 */
void friend_lossless_packet_cb(Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length,
                               void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "enter friend_lossless_packet_cb");

    if ((data == NULL) || (length == 0))
    {
        dbg(LOGLEVEL_DEBUG, "received empty lossless package!");
        return;
    }

    if (!is_master_friendnumber(tox, friend_number))
    {
        if (data[0] != TOXUTIL_CAPABILITIES_PACKET_ID)
        {
            dbg(LOGLEVEL_DEBUG, "received lossless package from somebody who's not master! : id=%d", (int)data[0]);
        }

        return;
    }

    switch (data[0])
    {
        case CONTROL_PROXY_MESSAGE_TYPE_PROXY_KILL_SWITCH:
            killSwitch();
            break;

        case CONTROL_PROXY_MESSAGE_TYPE_NOTIFICATION_TOKEN:
            handle_notification_token_packet(data, length);
            break;

        case CONTROL_PROXY_MESSAGE_TYPE_FRIEND_PUBKEY_FOR_PROXY:
            handle_friend_pubkey_packet(tox, data, length);
            break;

        case CONTROL_PROXY_MESSAGE_TYPE_GROUP_ID_FOR_PROXY:
            handle_group_id_packet(data, length);
            break;

        case TOXUTIL_CAPABILITIES_PACKET_ID:
            break;

        default:
            dbg(LOGLEVEL_INFO, "received unexpected ControlProxyMessageType:id=%d", (int)data[0]);
            break;
    }
}

/*
 * Send one saved message to the master (friend number 0).
 * "wrapped_data_hex" is the wrapped message from the database, as hex string.
 * "caller" is the name of the calling function, for the log.
 */
static void send_sync_msg_to_master(Tox *tox, const csorma_s *wrapped_data_hex, const char *caller)
{
    if ((wrapped_data_hex == NULL) || (wrapped_data_hex->s == NULL) || (wrapped_data_hex->l < 2))
    {
        return;
    }

    const size_t raw_message_len = wrapped_data_hex->l / 2;
    uint8_t *raw_message = calloc(1, raw_message_len);

    if (raw_message == NULL)
    {
        return;
    }

    if (hex_to_bin((const char *)wrapped_data_hex->s, wrapped_data_hex->l, raw_message, raw_message_len))
    {
        TOX_ERR_FRIEND_SEND_MESSAGE error = TOX_ERR_FRIEND_SEND_MESSAGE_OK;
        bool res = tox_util_friend_send_sync_message_v2(tox, 0, raw_message, raw_message_len, &error);
        dbg(LOGLEVEL_DEBUG, "%s: send_sync_msg res=%d; error=%d raw_message_len=%d", caller, (int)res, error,
            (int)raw_message_len);
    }
    else
    {
        dbg(LOGLEVEL_WARN, "%s: saved message is not valid hex, it is not sent", caller);
    }

    free(raw_message);
}

/*
 * Is this saved message a reaction?
 *
 * HINT: edits and reactions are saved with the same mtype. only the alter type in the raw message
 *       is different. it is 1 byte after the message id (32 bytes), seconds (4) and milliseconds (2)
 */
static bool is_saved_reaction(const Message *message)
{
    const size_t alter_type_pos = TOX_PUBLIC_KEY_SIZE + 4 + 2;
    const size_t hex_pos = alter_type_pos * 2; // every byte is saved as 2 hex digits

    if ((message->mtype != TOX_FILE_KIND_MESSAGEV2_ALTER) || (message->datahex == NULL)
            || (message->datahex->l < (hex_pos + 2)))
    {
        return false;
    }

    uint8_t alter_type = 0;

    if (!hex_to_bin((const char *)message->datahex->s + hex_pos, 2, &alter_type, 1))
    {
        return false;
    }

    return (alter_type == TOX_MESSAGEV2_ALTER_TYPE_REACTION);
}

/*
 * Can the app of the master use this saved message?
 *
 * HINT: an older app would ignore edits, and some apps would show the emoji of a reaction as
 *       the new text of the message. so they have to wait until the app is updated
 */
static bool master_can_use_message(Tox *tox, const Message *message)
{
    if (message->mtype != TOX_FILE_KIND_MESSAGEV2_ALTER)
    {
        return true;
    }

    if (is_saved_reaction(message))
    {
        return tox_util_friend_can_reaction_v2(tox, 0);
    }

    return tox_util_friend_can_correct_message_v2(tox, 0);
}

void send_sync_msgs_of_friend__messages(Tox *tox)
{
    Message *p = orma_selectFromMessage(o->db);

    if (p == NULL)
    {
        return;
    }

    MessageList *pl = p->orderBytimstamp_recvAsc(p)->toList(p);

    if (pl == NULL)
    {
        return;
    }

    // dbg(LOGLEVEL_DEBUG, "pl->items=%lld", (long long)pl->items);
    Message **pd = pl->l;

    for (int i = 0; i < pl->items; i++)
    {
        if (i == 0)
        {
            ping_push_service_if_master_offline("send_sync_msgs_of_friend__messages");
        }

        // HINT: it stays saved until the app is updated
        if (!master_can_use_message(tox, *pd))
        {
            pd++;
            continue;
        }

        send_sync_msg_to_master(tox, (*pd)->wrappeddatahex, "send_sync_msgs_of_friend__messages");

        pd++;
    }

    orma_free_MessageList(pl);
}

void send_sync_msgs_of_friend__groupmsgs(Tox *tox)
{
    Group_message *p = orma_selectFromGroup_message(o->db);

    if (p == NULL)
    {
        return;
    }

    Group_messageList *pl = p->orderBytimstamp_recvAsc(p)->toList(p);

    if (pl == NULL)
    {
        return;
    }

    // dbg(LOGLEVEL_DEBUG, "pl->items=%lld", (long long)pl->items);
    Group_message **pd = pl->l;

    for (int i = 0; i < pl->items; i++)
    {
        if (i == 0)
        {
            ping_push_service_if_master_offline("send_sync_msgs_of_friend__groupmsgs");
        }

        send_sync_msg_to_master(tox, (*pd)->wrappeddatahex, "send_sync_msgs_of_friend__groupmsgs");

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

// HINT: only the start of the answer of the push server is kept, it is only used for the log
#define PUSH_ANSWER_MAX_LEN 1000

struct push_answer
{
    char text[PUSH_ANSWER_MAX_LEN + 1];
    size_t len;
};

typedef enum PUSH_RESULT
{
    PUSH_RESULT_DONE = 0,     // the push server has answered. do not send again, or the server may be spammed
    PUSH_RESULT_RETRY = 1,    // the push server could not be reached. try again
    PUSH_RESULT_BACK_OFF = 2, // the push server got too many requests. wait a long time, then try again
} PUSH_RESULT;

/*
 * libcurl calls this function with the next part of the answer of the push server.
 *
 * return: the number of bytes that were handled. any other number makes libcurl stop the request
 */
static size_t curl_writefunc(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct push_answer *answer = (struct push_answer *)userdata;
    const size_t data_len = size * nmemb;
    const size_t free_space = PUSH_ANSWER_MAX_LEN - answer->len;
    size_t copy_len = data_len;

    if (copy_len > free_space)
    {
        copy_len = free_space;
    }

    memcpy(answer->text + answer->len, ptr, copy_len);
    answer->len = answer->len + copy_len;
    answer->text[answer->len] = '\0';

    return data_len;
}

/*
 * Ask the notification thread to send a push notification to the app of the master.
 * The push itself is sent a little later by notification_thread_func().
 */
void ping_push_service(void)
{
    dbg(LOGLEVEL_DEBUG, "ping_push_service");

    if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_NONE)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service:NOTIFICATION_METHOD NONE");
        return;
    }

    pthread_mutex_lock(&notification_mutex);
    const bool have_token = (NOTIFICATION__device_token != NULL);

    if (have_token)
    {
        need_send_notification = 1;
    }

    pthread_mutex_unlock(&notification_mutex);

    if (!have_token)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service: No NOTIFICATION__device_token");
    }
}

/*
 * The master gets new messages directly while he is online, so a push is only needed when he is offline.
 * "caller" is the name of the calling function, for the log.
 */
void ping_push_service_if_master_offline(const char *caller)
{
    if (masterIsOnline == false)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service:%s", caller);
        ping_push_service();
    }
}

/*
 * Send 1 push notification (an HTTP POST request) to the push server.
 * "url" is the token that the app of the master has sent to the proxy.
 */
static PUSH_RESULT send_push_request(const char *url)
{
    PUSH_RESULT result = PUSH_RESULT_RETRY;

    CURL *curl = curl_easy_init();

    if (curl == NULL)
    {
        return result;
    }

    struct push_answer answer;

    CLEAR(answer);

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

    curl_easy_setopt(curl, CURLOPT_URL, url);

    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 6.1; rv:60.0) Gecko/20100101 Firefox/60.0");

    struct curl_slist *headers_list = NULL;

    // add webpush needed headers
    headers_list = curl_slist_append(headers_list, "TTL: 18000"); // 5 hours in seconds

    headers_list = curl_slist_append(headers_list, "Content-Encoding: aes128gcm");

    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers_list);

    dbg(LOGLEVEL_DEBUG, "request=%s", url);

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_writefunc);

    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &answer);

    const CURLcode res = curl_easy_perform(curl);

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
            dbg(LOGLEVEL_DEBUG, "server_answer:OK:CURLINFO_RESPONSE_CODE=%ld, %s", http_code, answer.text);
            result = PUSH_RESULT_DONE;
        }
        else if (http_code == 429) // "Too Many Requests"
        {
            dbg(LOGLEVEL_DEBUG, "server_answer:Too Many Requests:backing off for 2 hours ...");
            result = PUSH_RESULT_BACK_OFF;
        }
        else
        {
            dbg(LOGLEVEL_DEBUG, "server_answer:ERROR:CURLINFO_RESPONSE_CODE=%ld, %s", http_code, answer.text);
            result = PUSH_RESULT_DONE;
        }
    }

    curl_slist_free_all(headers_list);
    curl_easy_cleanup(curl);

    return result;
}

/*
 * return: a copy of the push token (the caller has to free it), or NULL if there is no token
 */
static char *copy_device_token(void)
{
    char *token_copy = NULL;

    pthread_mutex_lock(&notification_mutex);

    if (NOTIFICATION__device_token != NULL)
    {
        const size_t len = strlen(NOTIFICATION__device_token);
        token_copy = calloc(1, len + 1);

        if (token_copy != NULL)
        {
            memcpy(token_copy, NOTIFICATION__device_token, len);
        }
    }

    pthread_mutex_unlock(&notification_mutex);

    return token_copy;
}

/*
 * This thread sends the push notifications, so that a slow push server does not block the main thread.
 * ping_push_service() sets need_send_notification, and this thread checks it every 500 ms.
 */
static void *notification_thread_func(void *UNUSED(data))
{
    uint64_t back_off_base_time = 0;

    while (true)
    {
        pthread_mutex_lock(&notification_mutex);
        const bool stop_thread = (notification_thread_stop != 0);
        const bool push_wanted = (need_send_notification == 1);
        pthread_mutex_unlock(&notification_mutex);

        if (stop_thread)
        {
            break;
        }

        const bool back_off_is_over = (back_off_base_time == 0) || (current_time_monotonic_app() > back_off_base_time);
        char *token = NULL;

        if (push_wanted && back_off_is_over && (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH))
        {
            token = copy_device_token();
        }

        // HINT: a token that does not start with "https://" is not used
        if ((token != NULL) && (strncmp(NOTIFICATION_GOTIFY_UP_PREFIX, token, strlen(NOTIFICATION_GOTIFY_UP_PREFIX)) == 0))
        {
            dbg(LOGLEVEL_DEBUG, "ping_push_service:NOTIFICATION_METHOD UNIFIEDPUSH");
            const PUSH_RESULT result = send_push_request(token);

            if (result == PUSH_RESULT_DONE)
            {
                pthread_mutex_lock(&notification_mutex);
                need_send_notification = 0;
                pthread_mutex_unlock(&notification_mutex);
            }
            else if (result == PUSH_RESULT_BACK_OFF)
            {
                // HINT: do not sleep here for the 2 hours. the thread has to notice when the program is stopped
                back_off_base_time = current_time_monotonic_app() + TWO_HOURS_IN_MILLIS;
            }
        }

        free(token);
        usleep_usec(1000 * 500); // sleep 500 ms
    }

    dbg(LOGLEVEL_INFO, "Notification:Clean thread exit!");
    return NULL;
}

// HINT: a saved group message starts with the public key of the peer as uppercase hex
#define GROUP_MSG_PEER_HEX_LEN (TOX_GROUP_PEER_PUBLIC_KEY_SIZE * 2)
// HINT: then comes the message id as 8 lowercase hex digits and a ":"
#define HEX_MSG_NUM_LEN_COLON 9

/*
 * A text message has arrived in a group. It is saved, and later sent to the master.
 */
static void group_message_callback(Tox *tox, uint32_t groupnumber, uint32_t peer_number, TOX_MESSAGE_TYPE UNUSED(type),
                                   const uint8_t *message, size_t length, uint32_t message_id, void *UNUSED(userdata))
{
    dbg(LOGLEVEL_DEBUG, "received group text message group:%d peer:%d", groupnumber, peer_number);

    if (((message == NULL) && (length > 0)) || (length > TOX_GROUP_MAX_MESSAGE_LENGTH))
    {
        return;
    }

    uint8_t public_key_bin[TOX_GROUP_PEER_PUBLIC_KEY_SIZE];
    CLEAR(public_key_bin);

    if (!tox_group_peer_get_public_key(tox, groupnumber, peer_number, public_key_bin, NULL))
    {
        dbg(LOGLEVEL_DEBUG, "received group text message from peer without pubkey?");
        return;
    }

    uint8_t group_id_bin[TOX_GROUP_CHAT_ID_SIZE];
    CLEAR(group_id_bin);

    if (!tox_group_get_chat_id(tox, groupnumber, group_id_bin, NULL))
    {
        dbg(LOGLEVEL_WARN, "group id unknown?");
        return;
    }

    ping_push_service_if_master_offline("group_message_callback");

    char public_key_hex[GROUP_MSG_PEER_HEX_LEN + 1];
    CLEAR(public_key_hex);
    bin2upHex(public_key_bin, sizeof(public_key_bin), public_key_hex, sizeof(public_key_hex));

    // HINT: the text for the master is: peer public key + message id + ":" + the message of the peer
    const size_t text_len = GROUP_MSG_PEER_HEX_LEN + HEX_MSG_NUM_LEN_COLON + length;
    const uint32_t raw_message_len = tox_messagev2_size(text_len, TOX_FILE_KIND_MESSAGEV2_SEND, 0);
    const uint32_t wrapped_len = tox_messagev2_size(raw_message_len, TOX_FILE_KIND_MESSAGEV2_SYNC, 0);
    const uint32_t ts_sec = timestamp_now();

    // HINT: 1 more byte for the text, because snprintf() adds a NULL byte after the ":"
    uint8_t *text = calloc(1, text_len + 1);
    uint8_t *raw_message = calloc(1, raw_message_len);
    uint8_t *wrapped_message = calloc(1, wrapped_len);
    Group_message *gm = orma_new_Group_message(o->db);
    uint8_t msg_id[TOX_PUBLIC_KEY_SIZE];
    CLEAR(msg_id);
    uint8_t sync_id[TOX_PUBLIC_KEY_SIZE];
    CLEAR(sync_id);
    bool ok = (text != NULL) && (raw_message != NULL) && (wrapped_message != NULL) && (gm != NULL);

    if (ok)
    {
        memcpy(text, public_key_hex, GROUP_MSG_PEER_HEX_LEN);
        snprintf((char *)(text + GROUP_MSG_PEER_HEX_LEN), HEX_MSG_NUM_LEN_COLON + 1, "%08x:", (unsigned int)message_id);

        if (length > 0)
        {
            memcpy(text + GROUP_MSG_PEER_HEX_LEN + HEX_MSG_NUM_LEN_COLON, message, length);
        }

        ok = tox_messagev2_wrap(text_len, TOX_FILE_KIND_MESSAGEV2_SEND, 0, text, ts_sec, 0, raw_message, msg_id);
    }

    if (ok)
    {
        // HINT: the master gets a "sync message". here the group id is used in the place of the sender
        ok = tox_messagev2_sync_wrap(raw_message_len, group_id_bin, TOX_FILE_KIND_MESSAGEV2_SEND,
                                     raw_message, 987, 775, wrapped_message, sync_id);
    }

    if (ok)
    {
        char msg_id_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
        CLEAR(msg_id_hex);
        bin2upHex(msg_id, sizeof(msg_id), msg_id_hex, sizeof(msg_id_hex));
        char sync_id_hex[(TOX_PUBLIC_KEY_SIZE * 2) + 1];
        CLEAR(sync_id_hex);
        bin2upHex(sync_id, sizeof(sync_id), sync_id_hex, sizeof(sync_id_hex));

        gm->groupid = bin_to_hex_csb(group_id_bin, sizeof(group_id_bin));
        gm->peerpubkey = csb(public_key_hex);
        gm->datahex = bin_to_hex_csb(message, length);
        gm->wrappeddatahex = bin_to_hex_csb(wrapped_message, wrapped_len);
        gm->message_id = message_id;
        gm->timstamp_recv = ts_sec;
        gm->message_hashid = csb(msg_id_hex);
        gm->message_sync_hashid = csb(sync_id_hex);
        int64_t inserted_id = orma_insertIntoGroup_message(gm);
        dbg(LOGLEVEL_DEBUG, "group_message inserted id: %lld msg_id=%s", (long long)inserted_id, msg_id_hex);
    }
    else
    {
        dbg(LOGLEVEL_WARN, "group message could not be saved");
    }

    if (gm != NULL)
    {
        orma_free_Group_message(gm);
    }

    free(wrapped_message);
    free(raw_message);
    free(text);
}

// HINT: enough space for the longest name from name0_list + " " + the longest name from name1_list
#define RANDOM_PEER_NAME_SIZE 100

/*
 * Make up a name like "Emma Smith". The proxy uses such a name in groups, so it looks like any other peer.
 */
static void make_random_peer_name(char *name, size_t name_size)
{
    const char *first_name = name0_list[randombytes_uniform(num_entries_name0_list)];
    const char *last_name = name1_list[randombytes_uniform(num_entries_name1_list)];
    snprintf(name, name_size, "%s %s", first_name, last_name);
}

/*
 * The master has invited the proxy into a group. The proxy joins with a random name.
 *
 * HINT: the invite comes over the friend connection, so "friend_number" tells who has sent it.
 *       only the master may put the proxy into a group. inside of a group the proxy can not tell
 *       which peer the master is, so this is the only place where that can be checked.
 */
static void group_invite_cb(Tox *tox, uint32_t friend_number, const uint8_t *invite_data, size_t length,
                            const uint8_t *UNUSED(group_name), size_t UNUSED(group_name_length), void *UNUSED(user_data))
{
    if (!is_master_friendnumber(tox, friend_number))
    {
        dbg(LOGLEVEL_WARN, "received group invite from somebody who's not master!:fnum=%d", friend_number);
        return;
    }

    char new_peer_name[RANDOM_PEER_NAME_SIZE];
    CLEAR(new_peer_name);
    make_random_peer_name(new_peer_name, sizeof(new_peer_name));
    dbg(LOGLEVEL_DEBUG, "new peername=%s", new_peer_name);

    Tox_Err_Group_Invite_Accept error = TOX_ERR_GROUP_INVITE_ACCEPT_OK;
    uint32_t new_grp_num = tox_group_invite_accept(tox, friend_number, invite_data, length,
                           (const uint8_t *)new_peer_name, strlen(new_peer_name),
                           NULL, 0,
                           &error);

    if (new_grp_num == UINT32_MAX)
    {
        dbg(LOGLEVEL_WARN, "tox_group_invite_accept failed");
        return;
    }

    uint8_t group_id_bin[TOX_GROUP_CHAT_ID_SIZE];
    CLEAR(group_id_bin);

    if (tox_group_get_chat_id(tox, new_grp_num, group_id_bin, NULL))
    {
        char group_id_hex[(TOX_GROUP_CHAT_ID_SIZE * 2) + 1];
        CLEAR(group_id_hex);
        bin2upHex(group_id_bin, sizeof(group_id_bin), group_id_hex, sizeof(group_id_hex));
        add_group_to_db(group_id_hex, tox_group_key_hex_size_without_null_termin);
    }

    dbg(LOGLEVEL_INFO, "tox_group_invite_accept:%d", error);
    updateToxSavedata(tox);
}

static void group_custom_packet_cb(Tox *tox, uint32_t group_number, uint32_t peer_id, const uint8_t *data,
                                   size_t length, void *UNUSED(user_data))
{
    mid_on_group_custom_packet(g_mid_state, tox, group_number, peer_id, data, length);
}

static void group_moderation_cb(Tox *tox, uint32_t group_number, uint32_t source_peer_id, uint32_t target_peer_id,
                                Tox_Group_Mod_Event mod_type, void *UNUSED(user_data))
{
    bool we_were_kicked = mid_on_group_moderation(g_mid_state, tox, group_number, source_peer_id, target_peer_id, mod_type);

    if (we_were_kicked)
    {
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
    switch (exit_type)
    {
        case TOX_GROUP_EXIT_TYPE_QUIT:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_QUIT", peer_id, group_number, exit_type);
            break;

        case TOX_GROUP_EXIT_TYPE_TIMEOUT:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_TIMEOUT", peer_id, group_number, exit_type);
            break;

        case TOX_GROUP_EXIT_TYPE_DISCONNECTED:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_DISCONNECTED", peer_id, group_number,
                exit_type);
            break;

        case TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED", peer_id, group_number,
                exit_type);
            break;

        case TOX_GROUP_EXIT_TYPE_KICK:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_KICK", peer_id, group_number, exit_type);
            break;

        case TOX_GROUP_EXIT_TYPE_SYNC_ERROR:
            dbg(LOGLEVEL_DEBUG, "Peer %d left group %d reason: %d TOX_GROUP_EXIT_TYPE_SYNC_ERROR", peer_id, group_number,
                exit_type);
            break;
    }

    updateToxSavedata(tox);

    mid_on_group_peer_exit(g_mid_state, tox, group_number, exit_type);
}

static void group_self_join_cb(Tox *tox, uint32_t group_number, void *UNUSED(user_data))
{
    dbg(LOGLEVEL_DEBUG, "You joined group %d", group_number);
    updateToxSavedata(tox);

    // HINT: tell the middleware our own name in this group. the name is empty if it can not be read
    uint8_t name[TOX_MAX_NAME_LENGTH + 1];
    CLEAR(name);
    Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
    size_t name_len = tox_group_self_get_name_size(tox, group_number, &err);

    if ((err != TOX_ERR_GROUP_SELF_QUERY_OK) || (name_len > TOX_MAX_NAME_LENGTH)
            || (!tox_group_self_get_name(tox, group_number, name, &err)))
    {
        name_len = 0;
    }

    mid_on_group_self_join(g_mid_state, tox, group_number, name, name_len);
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

    for (size_t k = 0; k < num_groups; k++)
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

    for (size_t k = 0; k < num_friends; k++)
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

/*
 * At startup: every group where the proxy still has its default name "ToxProxy" gets a random name.
 */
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

    for (size_t k = 0; k < num_groups; k++)
    {
        const uint32_t gnum = grouplist[k];

        // HINT: a name with another length is not the default name, and a longer name would not fit into "name"
        uint8_t name[TOX_MAX_NAME_LENGTH + 1];
        CLEAR(name);

        if (tox_group_self_get_name_size(tox, gnum, NULL) != strlen(my_owm_name))
        {
            continue;
        }

        tox_group_self_get_name(tox, gnum, name, NULL);

        if (strncmp((const char *)name, my_owm_name, strlen(my_owm_name)) != 0)
        {
            continue;
        }

        char new_peer_name[RANDOM_PEER_NAME_SIZE];
        CLEAR(new_peer_name);
        make_random_peer_name(new_peer_name, sizeof(new_peer_name));
        tox_group_self_set_name(tox, gnum, (const uint8_t *)new_peer_name, strlen(new_peer_name), NULL);
        mid_self_set_name(g_mid_state, tox, gnum, (const uint8_t *)new_peer_name, strlen(new_peer_name));
        dbg(LOGLEVEL_DEBUG, "gnum=%d new peername=%s", gnum, new_peer_name);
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

    if (access(dir_path, R_OK) == 0)
    {
        printf("Current directory is readable\n");
    }
    else
    {
        printf("Read access denied on current directory\n");
        exit(-3);
    }

    if (access(dir_path, W_OK) == 0)
    {
        printf("Current directory is writable\n");
    }
    else
    {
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

/*
 * Step 1 of the sync aging (see db_process_old_sync_items): groups.
 */
static void remove_old_groups(Tox *tox)
{
    // 1. count up for groups that were NOT seen in this sync
    run_sql("UPDATE \"Group\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0'",
            "UPDATE \"Group\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0';");

    // 2. start again at 0 for groups that were seen in this sync
    Group *g = orma_updateGroup(o->db);

    if (g != NULL)
    {
        int64_t affected_rows3 = g->missed_sync_countSet(g, (int32_t)0)->sync_seenEq(g, (int32_t)1)->execute(g);
        dbg(LOGLEVEL_INFO, "missed_sync_countSet: affected rows: %d", (int)affected_rows3);
    }

    // 3. leave the groups that were missing in the last 2 syncs
    Group *p = orma_selectFromGroup(o->db);

    if (p == NULL)
    {
        return;
    }

    GroupList *pl = p->missed_sync_countGe(p, (int32_t)2)->orderBygroupidAsc(p)->toList(p);

    if (pl == NULL)
    {
        return;
    }

    dbg(LOGLEVEL_INFO, "should leave group: pl->items=%lld", (long long)pl->items);

    for (int i = 0; i < pl->items; i++)
    {
        const csorma_s *group_id_hex = pl->l[i]->groupid;
        uint8_t group_id_bin[TOX_GROUP_CHAT_ID_SIZE];

        // HINT: if it is not a group id, then tox has no such group. only the db row is deleted below
        if (hex_to_bin((const char *)group_id_hex->s, group_id_hex->l, group_id_bin, sizeof(group_id_bin)))
        {
            Tox_Err_Group_State_Queries err1;
            uint32_t group_number = tox_group_by_chat_id(tox, group_id_bin, &err1);

            dbg(LOGLEVEL_INFO, "trying to leave old group: %s res=%d gnum=%d", group_id_hex->s, (int)err1, (int)group_number);

            if ((err1 == TOX_ERR_GROUP_STATE_QUERIES_OK) && (group_number != UINT32_MAX))
            {
                // leave old group
                mid_announce_leave(g_mid_state, tox, group_number);
                tox_group_leave(tox, group_number, (const uint8_t *)"", 0, NULL);
                mid_on_group_delete(g_mid_state, tox, group_number);
                dbg(LOGLEVEL_INFO, "leave old group: %s", group_id_hex->s);
                updateToxSavedata(tox);
            }
        }
    }

    orma_free_GroupList(pl);

    Group *g_del = orma_deleteFromGroup(o->db);

    if (g_del != NULL)
    {
        int64_t affected_rows2 = g_del->missed_sync_countGe(g_del, (int32_t)2)->execute(g_del);
        dbg(LOGLEVEL_INFO, "have deleted groups (affected rows): %d", (int)affected_rows2);
    }
}

/*
 * Step 2 of the sync aging (see db_process_old_sync_items): friends. The master is never removed.
 */
static void remove_old_friends(Tox *tox)
{
    // 1. count up for friends that were NOT seen in this sync
    run_sql("UPDATE \"Friend\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0' AND is_master = '0'",
            "UPDATE \"Friend\" SET missed_sync_count = missed_sync_count + 1 WHERE sync_seen = '0' AND is_master = '0';");

    // 2. start again at 0 for friends that were seen in this sync
    Friend *f = orma_updateFriend(o->db);

    if (f != NULL)
    {
        int64_t affected_rows3 = f->missed_sync_countSet(f, (int32_t)0)->sync_seenEq(f, (int32_t)1)->is_masterEq(f,
                                 (int32_t)0)->execute(f);
        dbg(LOGLEVEL_INFO, "friend missed_sync_countSet: affected rows: %d", (int)affected_rows3);
    }

    // 3. remove the friends that were missing in the last 2 syncs
    Friend *p = orma_selectFromFriend(o->db);

    if (p == NULL)
    {
        return;
    }

    FriendList *pl = p->missed_sync_countGe(p, (int32_t)2)->is_masterEq(p, (int32_t)0)->orderBypubkeyAsc(p)->toList(p);

    if (pl == NULL)
    {
        return;
    }

    dbg(LOGLEVEL_INFO, "should leave old friend: pl->items=%lld", (long long)pl->items);

    for (int i = 0; i < pl->items; i++)
    {
        const csorma_s *public_key_hex = pl->l[i]->pubkey;
        uint8_t public_key_bin[TOX_PUBLIC_KEY_SIZE];

        // HINT: if it is not a public key, then tox has no such friend. only the db row is deleted below
        if (hex_to_bin((const char *)public_key_hex->s, public_key_hex->l, public_key_bin, sizeof(public_key_bin)))
        {
            Tox_Err_Friend_By_Public_Key err1;
            uint32_t friend_number = tox_friend_by_public_key(tox, public_key_bin, &err1);

            dbg(LOGLEVEL_INFO, "trying to leave old friend: %s res=%d fnum=%d", public_key_hex->s, (int)err1, (int)friend_number);

            if ((err1 == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK) && (friend_number != UINT32_MAX))
            {
                // leave old friend
                tox_friend_delete(tox, friend_number, NULL);
                dbg(LOGLEVEL_INFO, "leave old friend: %s", public_key_hex->s);
                updateToxSavedata(tox);
                check_if_master_is_friend_zero(tox);
            }
        }

        if (public_key_hex->l > 2) // sanity check, pubkey hex string should be at least 2 char long
        {
            Friend *f_del = orma_deleteFromFriend(o->db);

            if (f_del != NULL)
            {
                // HINT: the where clause frees the string that it gets, so give it a copy
                int64_t affected_rows2 = f_del->pubkeyEq(f_del, csb((const char *)public_key_hex->s))->execute(f_del);
                dbg(LOGLEVEL_INFO, "have deleted friend from db (affected rows): %d", (int)affected_rows2);
            }
        }
    }

    orma_free_FriendList(pl);
}

/*
 * This runs when a sync finishes successfully. In a sync the master sends all his groups and friends.
 * A group or friend that was missing in 2 syncs in a row is not used by the master anymore, and is removed.
 */
void db_process_old_sync_items(Tox *tox)
{
    remove_old_groups(tox);
    remove_old_friends(tox);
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















/*
 * Write the capabilities of this toxcore version into the log: first the number, then the name of each set bit.
 */
static void log_capabilities(void)
{
    // HINT: the position in this list is the bit number. see TOX_CAPABILITY_* in toxcore_amalgamation_no_toxav.c
    const char *capability_names[] =
    {
        "CAPABILITIES",
        "MSGV2",
        "TOXAV_H264",
        "MSGV3",
        "FTV2",
        "TOXAV_H265",
        "FTV2A",
        "MSGV2_CORRECT",
        "MSGV2_REACTION",
    };
    const size_t num_names = sizeof(capability_names) / sizeof(capability_names[0]);

    const uint64_t capabilities = tox_self_get_capabilities();
    dbg(LOGLEVEL_INFO, "toxcore capabilities: %llu (0x%llx)", (unsigned long long)capabilities,
        (unsigned long long)capabilities);

    for (size_t bit = 0; bit < 64; bit++)
    {
        if (((capabilities >> bit) & 1) == 1)
        {
            const char *name = (bit < num_names) ? capability_names[bit] : "unknown";
            dbg(LOGLEVEL_INFO, "toxcore capability: bit %d %s", (int)bit, name);
        }
    }
}

/*
 * At startup: if there are still group messages for the master in the database, wake up his app.
 */
static void ping_push_service_if_group_messages_wait(void)
{
    Group_message *p = orma_selectFromGroup_message(o->db);

    if (p == NULL)
    {
        return;
    }

    if (p->count(p) > 0)
    {
        dbg(LOGLEVEL_DEBUG, "ping_push_service:have_any_groupmessages");
        ping_push_service();
    }
}

static void print_toxid_banner(const char *toxid_hex)
{
    fprintf(stdout, "#############################################################\n");
    fprintf(stdout, "#############################################################\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "ToxID:%s\n", toxid_hex);
    fprintf(stdout, "\n");
    fprintf(stdout, "#############################################################\n");
    fprintf(stdout, "#############################################################\n");
}

// HINT: 1 loop takes a bit more than 20 ms, so this is about every 20 seconds
#define STARTUP_LOOPS_UNTIL_BOOTSTRAP (50 * 20)
#define STARTUP_MAX_BOOTSTRAP_TRIES 2

/*
 * Run tox until it is online. While it is not online, bootstrap again about every 20 seconds.
 * After STARTUP_MAX_BOOTSTRAP_TRIES tries the waiting ends anyway, and the main loop bootstraps again later.
 */
static void wait_until_online(Tox *tox, const char *toxid_hex)
{
    const time_t start_time = time(NULL);
    long long loop_counter = 0;
    int tries = 0;

    while (true)
    {
        tox_iterate(tox, NULL);
        mid_iterate(g_mid_state, tox);
        usleep_usec(tox_iteration_interval(tox) * 1000);

        if (tox_self_get_connection_status(tox) != TOX_CONNECTION_NONE)
        {
            dbg(LOGLEVEL_INFO, "Tox online, took %llu seconds", (unsigned long long)(time(NULL) - start_time));
            break;
        }

        c_sleep(20);
        loop_counter++;

        if (loop_counter > STARTUP_LOOPS_UNTIL_BOOTSTRAP)
        {
            tries++;
            loop_counter = 0;
            dbg(LOGLEVEL_WARN, "Tox NOT online yet, (startup) bootstrapping again ...");
            bootstrap(tox);

            if (tries >= STARTUP_MAX_BOOTSTRAP_TRIES)
            {
                dbg(LOGLEVEL_WARN, "Tox NOT online for a long time, breaking bootstrap loop and starting iteration anyway.");
                break;
            }
        }
    }

    print_toxid_banner(toxid_hex);
}

// HINT: this is only an approximation
#define RETRY_SYNC_EVERY_X_SECONDS 20

/*
 * The main loop. It runs until the program is stopped with SIGINT (Ctrl+C).
 */
static void run_main_loop(Tox *tox)
{
    uint64_t loop_counter = 0;

    while (tox_loop_running)
    {
        tox_iterate(tox, NULL);
        mid_iterate(g_mid_state, tox);
        usleep_usec(tox_iteration_interval(tox) * 1000);

        if ((masterIsOnline == true) && (loop_counter % (20 * RETRY_SYNC_EVERY_X_SECONDS) == 0))
        {
            send_sync_msgs(tox);
        }

        // TODO: this is just to make sure stuff is saved
        //       make it better!
        if (loop_counter % 30000 == 0)
        {
            updateToxSavedata(tox);
        }

        loop_counter++;

        // check if we are offline for a while
        if (offline_bootstrap_is_due(timestamp_now()))
        {
            dbg(LOGLEVEL_INFO, "Tox NOT online, bootstrapping again ...");
            bootstrap(tox);
            // reset timestamp, that we do not bootstrap on every tox_iterate() loop
            my_last_online_ts = timestamp_now();
        }

        check_sync_timeout(tox);
    }

    fprintf(stderr, "main loop was stopped, pid=%d\n", (int)getpid());
}

/*
 * Tell tox which function to call for which event.
 */
static void register_tox_callbacks(Tox *tox)
{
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
    tox_utils_callback_friend_reaction_v2(tox, friend_reaction_v2_cb);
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
}

// HINT: true while the notification thread runs. only the main thread uses this
static bool notification_thread_is_running = false;

static void start_notification_thread(void)
{
#if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
    curl_global_init(CURL_GLOBAL_ALL);
    pthread_mutex_lock(&notification_mutex);
    need_send_notification = 0;
    notification_thread_stop = 0;
    pthread_mutex_unlock(&notification_mutex);

    if (pthread_create(&notification_thread, NULL, notification_thread_func, (void *)NULL) != 0)
    {
        dbg(LOGLEVEL_ERROR, "Notification Thread create failed");
    }
    else
    {
        notification_thread_is_running = true;
#ifndef __APPLE__
        pthread_setname_np(notification_thread, "t_notif");
#endif
        dbg(LOGLEVEL_INFO, "Notification Thread successfully created");
    }

#endif
}

static void stop_notification_thread(void)
{
#if (NOTIFICATION_METHOD == NOTIFICATION_METHOD_UNIFIEDPUSH)
    pthread_mutex_lock(&notification_mutex);
    notification_thread_stop = 1;
    pthread_mutex_unlock(&notification_mutex);

    // HINT: waiting for a thread that was never started is not allowed
    if (notification_thread_is_running)
    {
        pthread_join(notification_thread, NULL);
        notification_thread_is_running = false;
    }

    curl_global_cleanup();
#endif
}

/*
 * Write a text into a file. It is no error if that does not work.
 */
static void write_text_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");

    if (fp)
    {
        fprintf(fp, "%s", text);
        fclose(fp);
    }
}

/*
 * Get our own ToxID as hex string into "toxid_hex", and save it in the database and in the toxid text files.
 */
static void save_own_toxid(const Tox *tox, char *toxid_hex, size_t toxid_hex_size)
{
    uint8_t tox_id_bin[TOX_ADDRESS_SIZE];
    tox_self_get_address(tox, tox_id_bin);
    bin2upHex(tox_id_bin, sizeof(tox_id_bin), toxid_hex, (uint32_t)toxid_hex_size);

    // HINT: delete any entries with other toxid in the database
    Self *self_delete = orma_deleteFromSelf(o->db);

    if (self_delete != NULL)
    {
        int64_t deleted_rows = self_delete->toxidNotEq(self_delete, csc(toxid_hex,
                               tox_address_hex_size_without_null_termin))->execute(self_delete);

        if (deleted_rows > 0)
        {
            dbg(LOGLEVEL_WARN, "deleted old toxid count: %lld", (long long)deleted_rows);
        }
    }

    // HINT: update the row with our toxid. if there is no row yet, then add it
    int64_t affected_rows = 0;
    Self *self_update = orma_updateSelf(o->db);

    if (self_update != NULL)
    {
        affected_rows = self_update->toxidSet(self_update, csc(toxid_hex,
                                              tox_address_hex_size_without_null_termin))->execute(self_update);
    }

    if (affected_rows >= 1)
    {
        dbg(LOGLEVEL_INFO, "updated toxid: %lld", (long long)affected_rows);
    }
    else
    {
        Self *self_new = orma_new_Self(o->db);

        if (self_new != NULL)
        {
            self_new->toxid = csc(toxid_hex, tox_address_hex_size_without_null_termin);
            int64_t inserted_id = orma_insertIntoSelf(self_new);

            if (inserted_id < 0)
            {
                dbg(LOGLEVEL_ERROR, "inserting toxid failed");
            }
            else
            {
                dbg(LOGLEVEL_INFO, "inserted toxid: %lld", (long long)inserted_id);
            }

            orma_free_Self(self_new);
        }
    }

#ifdef WRITE_MY_TOXID_TO_FILE
    write_text_file(my_toxid_filename_txt, toxid_hex);
    write_text_file(my_toxid_filename_txt2, toxid_hex);
#endif
}

static void close_logfile(void)
{
    if (logfile)
    {
        fclose(logfile);
        logfile = NULL;
    }
}

/*
 * Read the command line options. The program is stopped here for --help, --version and wrong options.
 */
static void parse_command_line(int argc, char *argv[])
{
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
            case 0:        /* long options toggles */
                break;

            case 'T':
                use_tor = 1;
                break;

            case 'v':
                printf("ToxProxy version: %s\n", global_version_string);
                close_logfile();
                exit(0);

            case 'h':
                printf("Usage: %s [OPTIONS]\n", argv[0]);
                printf("  -T,                                  use TOR as Relay\n");
                printf("  -v, --version                        show version\n");
                printf("  -h, --help                           print this help and exit\n");
                printf("\n");
                close_logfile();
                exit(0);

            default:
                // HINT: getopt_long() has already printed what is wrong with the option
                fprintf(stderr, "Try `%s --help' for more information.\n", argv[0]);
                close_logfile();
                exit(-2);
        }
    }
}

int main(int argc, char *argv[])
{
    check_current_directory_writeable();
    openLogFile();

    fprintf(stdout, "ToxProxy version: %s\n", global_version_string);
    dbg(LOGLEVEL_INFO, "ToxProxy version: %s", global_version_string);
    dbg(LOGLEVEL_INFO, "libsodium version: %s", sodium_version_string());
    dbg(LOGLEVEL_INFO, "toxcore version: v%d.%d.%d", (int)tox_version_major(), (int)tox_version_minor(),
        (int)tox_version_patch());
    log_capabilities();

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

    parse_command_line(argc, argv);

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

    if (sodium_init() == -1)
    {
        dbg(LOGLEVEL_WARN, "some issue initializing sodium");
    }

    all_groups_peer_name(tox);

    char toxid_hbuf[(TOX_ADDRESS_SIZE * 2) + 1];
    CLEAR(toxid_hbuf);
    save_own_toxid(tox, toxid_hbuf, sizeof(toxid_hbuf));

    migrate_legacy_masterfile();

    // ---------- check that master is actually friend number 0 (zero) -----------
    // if this check fails. stop here
    check_if_master_is_friend_zero(tox);
    // ---------- check that master is actually friend number 0 (zero) -----------

    start_notification_thread();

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


    register_tox_callbacks(tox);

    updateToxSavedata(tox);

    ping_push_service_if_group_messages_wait();

    wait_until_online(tox, toxid_hbuf);

    tox_loop_running = 1;
    signal(SIGINT, sigint_handler);
#ifndef __APPLE__
    pthread_setname_np(pthread_self(), "t_main");
#endif

    run_main_loop(tox);

#ifdef TOX_HAVE_TOXUTIL
    tox_utils_kill(tox);
#else
    tox_kill(tox);
#endif

    stop_notification_thread();

    mid_free(g_mid_state);
    shutdown_db();

    close_logfile();

    // HINT: for gprof you need an "exit()" call
    exit(0);
}

#ifdef __cplusplus
}  // extern "C"
#endif
