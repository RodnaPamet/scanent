scanent @VERSION@ for @PLATFORM_LABEL@
=========================================

scanent, the Agent Estate Scanner, with the Node.js it runs on. Nothing is
installed and no administrator rights are needed: unpack the folder and run
./scanent from it. No Docker needed.

Before you unpack
-----------------
1. Verify the zip you downloaded (the commands are in docs/verify-a-release.md
   in the repository, under "The portable zips").
2. Unpack it into a folder of your own, with unzip, which keeps the files'
   permissions:
       unzip scanent-@VERSION@-@PLATFORM@.zip -d ~/scanent-app

Running it
----------
    cd ~/scanent-app/scanent-@VERSION@-@PLATFORM@
    ./scanent init --dir ~/scanent
    ./scanent assess --config ~/scanent/config.json

init writes scanent.env beside the configuration. Put each credential's value
after its "=" there; the launcher reads that file on every run that names
--config, as "docker run --env-file" would. A variable already set in your
shell wins. Values never appear on the command line. Results go to the out
folder inside the set-up folder unless you choose another.

Run it as an ordinary user, ideally one kept for scanning: it reads what that
user can read. It needs no root, and warns when started as root.

The full guide is docs/guide/run-it.md in the repository.

What the launcher checks
------------------------
Before every run, ./scanent checks this folder and the configuration's
folder. If a file or folder is owned by somebody other than you or root, or
can be changed by other users, it refuses to run (exit code 4) and prints the
chmod or chown that fixes it.

On Linux, Node needs glibc 2.28 or later (for example RHEL 8, Debian 10,
Ubuntu 20.04, or anything newer) and libstdc++, which a standard install has.
It does not run on musl, so not on Alpine.

What is in here
---------------
    scanent                     the launcher (a POSIX sh script; read it before you run it)
    node/bin/node, node/LICENSE Node.js @NODE_VERSION@, unchanged from nodejs.org
    app/                        scanent's compiled JavaScript and its dependencies
    app/LICENSE, app/NOTICE     scanent's licence and notices
