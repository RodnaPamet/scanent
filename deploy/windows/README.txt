scanent @VERSION@ for Windows (x64)
===================================

scanent, the Agent Estate Scanner, with the Node.js it runs on. Nothing is
installed: unpack the folder and run scanent.cmd from it. No Docker needed.

Before you unpack
-----------------
1. Verify the zip you downloaded (the commands are in docs/verify-a-release.md
   in the repository, under "The Windows zip").
2. Clear the "downloaded from the internet" mark, so Windows does not ask
   about each file:
       Unblock-File .\scanent-@VERSION@-windows-x64.zip
3. Unpack it into a folder of your own, for example under your user profile:
       Expand-Archive .\scanent-@VERSION@-windows-x64.zip -DestinationPath $HOME\scanent

Running it
----------
    cd $HOME\scanent\scanent-@VERSION@-windows-x64
    .\scanent.cmd init --dir $HOME\scanent\estate
    .\scanent.cmd assess --config $HOME\scanent\estate\config.json

init writes scanent.env beside the configuration. Put each credential's value
after its "=" there; the launcher reads that file on every run that names
--config, as "docker run --env-file" would. A variable already set in your
session wins. Values never appear on the command line.

Instructions
------------
The client guide is in the guide folder beside this file. Each page is plain
text (Markdown) and opens in Notepad:

    guide\README.md         start here: what the scan is and the steps in order
    guide\run-it.md         the commands, under "On Windows, without Docker"
    guide\what-it-reads.md  the read-only access to grant for each system
    guide\read-the-report.md, guide\findings.md, guide\faq.md

The read-only access requests for your administrators are written for you:
    .\scanent.cmd init --draft --dir $HOME\scanent\estate
writes an access folder under that folder, with one request per administrator,
the scripts that create and remove exactly that access, and the hosts to open
in the firewall. scanent runs none of those scripts.

What the launcher checks
------------------------
Windows keeps no file-permission bits, so scanent.ps1 checks the access lists
of this folder and of the configuration's folder before every run. If anybody
other than you, SYSTEM or Administrators can change them, it refuses to run
(exit code 4) and prints the icacls command that fixes it.

The two scripts are not code-signed. scanent.cmd starts PowerShell with
"-ExecutionPolicy Bypass" for that one process only; read both files before
you run them. If your endpoint protection asks, scanent runs as node.exe from
this folder.

What is in here
---------------
    scanent.cmd, scanent.ps1   the launcher
    node\node.exe, node\LICENSE   Node.js @NODE_VERSION@, unchanged from nodejs.org
    app\                        scanent's compiled JavaScript and its dependencies
    app\LICENSE, app\NOTICE     scanent's licence and notices
    guide\                      the client guide (docs/guide/ in the repository)
