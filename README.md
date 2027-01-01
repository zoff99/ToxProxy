# ToxProxy

### Offline Messages for Tox

ToxProxy provides offline message relay functionality for the Tox messaging protocol, acting as a persistent proxy that buffers messages when your primary device is offline and delivers them when you reconnect.<br>

ToxProxy is designed to run continuously on a server or always-on device, configured to accept control commands only from a specific Master device's public key.<br>

#### Key Features

- **Message Buffering**: Stores messages when your "Master" device (typically a mobile phone) is offline
- **Push Notifications**: Can wake up your Master device when new messages arrive via configurable push servers
- **Cross-Platform**: Builds on Linux, macOS, and Windows (via cross-compilation)
- **SQLite Storage**: Uses a custom C ORM (csorma) for persistent message storage

#### Technical Stack

- **Core**: C implementation using toxcore amalgamation for Tox protocol support
- **Dependencies**: libsodium (encryption), libcurl (push notifications), pthread (threading)
- **Database**: SQLite with custom csorma ORM for schema management
- **Build**: Requires openjdk-17-jdk for code generation during build process
<br>

[![Liberapay](https://img.shields.io/liberapay/goal/zoff.svg?logo=liberapay)](https://liberapay.com/zoff/donate)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/zoff99/ToxProxy)

<img height="300" src="https://raw.githubusercontent.com/zoff99/ToxProxy/zoff99/tweaks_001/pix/toxproxy_001_medium.jpg"></img><br>

##### building on Linux and macOS

```bash
# install libsodium-dev libcurl4-gnutls-dev openjdk-17-jdk (depending on your OS)
git clone https://github.com/zoff99/ToxProxy
cd ToxProxy/src/
make
ls -al ToxProxy
# openjdk-17-jdk is not needed to run ToxProxy, only for building it
```

##### build for Windows on a Linux machine

```bash
# install docker.io rsync (depending on your Linux Distro)
git clone https://github.com/zoff99/ToxProxy
cd ToxProxy/.localrun/
./docker_it_win.sh build
./docker_it_win.sh
ls -al windows_ub20/artefacts/ToxProxy.exe
# copy ToxProxy.exe to your windows machine
```

##### unit tests
The unit tests call the functions of `ToxProxy.c` directly. They never use the network:
Tox is not connected, and libcurl is replaced by a fake.
```bash
# install libsodium-dev openjdk-17-jdk (depending on your OS)
cd ./unit_test/
make test_all
# and with AddressSanitizer, UBSanitizer and ThreadSanitizer
./run_sanitized.sh
```

##### unit tests with Fil-C
[Fil-C](https://fil-c.org) is a memory safe C compiler. ToxProxy and all its libraries are compiled with it,
and any out of bounds access or use after free stops the tests.
```bash
# install docker.io (depending on your Linux Distro)
cd ./cfil_unit_test/
./run_docker_filc.sh build # only needed once
./run_docker_filc.sh
```

##### Test coverage
Coverage shows how much of the code is really used when all tests are run. Lines that are never used can hide bugs.<br>
It is measured for `ToxProxy.c`, but not for toxcore, csorma and SQLite, which have their own tests.
<br>
<img src="https://github.com/zoff99/ToxProxy/releases/download/nightly/coverage_01_screen.png" width="400">
<br>
CI makes this image from the real console output on each push to the main branch.
The commit and the date and time (UTC) at the bottom show how old it is.<br>
to measure it yourself, you need gcc, make, java, libsodium and gcovr:
```bash
cd ./unit_test/
./run_coverage.sh
```

##### 🚀 Featured Applications

Join a growing community of security-conscious people. Check out these featured applications:

*   **[TRIfA](https://github.com/zoff99/ToxAndroidRefImpl)**: The Tox flagship secure messenger for Android.
*   **[TRIfAma](https://github.com/zoff99/trifa_ma)**: The Tox flagship messenger - More Appeal, same Tox.
*   **[TRIfA for Desktop](https://github.com/Zoxcore/trifa_material)**: The feature rich Tox Desktop Messaging Client.
*   **[Tox Push Msgs](https://github.com/zoff99/tox_push_msg_app)**: The Companion App for TRIfA and TRIfA for Desktop to enable Push Messages.
*   **[ToxProxy](https://github.com/zoff99/ToxProxy)**: Offline message relay functionality for TRIfA and TRIfA for Desktop.
*   **[ToLoShare](https://github.com/zoff99/ToLoShare)**: A specialized Android application for secure, peer-to-peer real-time location sharing.
*   **[ToLoShare for Desktop](https://github.com/zoff99/ToLoShare_material)**: A cross-platform desktop application for secure peer-to-peer real-time location sharing.
*   **[ToFShare](https://github.com/zoff99/ToFShare)**: Secure decentralized file sharing for Android using the Tox protocol.
*   **[tox_videoplayer](https://github.com/zoff99/tox_videoplayer)**: A command-line application that streams video and audio content over the Tox network.
*   **[Tox Kodi video addon](https://github.com/zoff99/kodi_tox_plugin)**: Kodi add-on for streaming video from a Tox client.
*   **[EasyFill](https://github.com/zoff99/easyfill)**: Private, offline, one-click Firefox form filler.

<br>
Any use of this project's code by GitHub Copilot, past or present, is done
without our permission.  We do not consent to GitHub's use of this project's
code in Copilot.
<br>
No part of this work may be used or reproduced in any manner for the purpose of training artificial intelligence technologies or systems.

