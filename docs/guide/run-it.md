# Run it: from nothing to a first report

This page is the shortest path to a first report, using Docker. Docker is a
program that runs other programs in a sealed box called a container. The
scanner is delivered as such a box, called an image.

You need:

- a computer with Docker, that can reach the systems you want scanned;
- a Linux or macOS terminal. On Windows, use WSL (Windows Subsystem for
  Linux, which gives you a Linux terminal), or the Windows zip, which needs
  no Docker ([On Windows, without Docker](#on-windows-without-docker)). The
  commands are written for the `bash` or `zsh` shell, which is what those
  terminals run. With no Docker on Linux or a Mac, there is a zip for those
  too ([On Linux or macOS, without Docker](#on-linux-or-macos-without-docker));
- `git`, for step 1 only;
- the read-only access for each system you want scanned. Asking for it is
  usually the slow part: see [what-it-reads.md](what-it-reads.md).

Type the commands in a terminal, in one folder, in order. Nothing here
changes any of your systems.

## 1. Get the scanner

Download the finished scanner:

```bash
export IMAGE=ghcr.io/rodnapamet/scanent:0.31.0
docker pull "$IMAGE"
```

The first line gives the image a name. The other steps use that name.

The download is public: it needs no account with us or with GitHub, and no
password. A site with no internet uses the air-gapped bundle instead
([../quick-start.md](../quick-start.md#a-site-with-no-internet)).

## 2. Make a short name for "run the scanner safely"

Every step runs the scanner the same way. Type this once in the terminal you
will use. It makes `scanent` a short name for the long command:

```bash
scanent() {
  docker run --rm --user "$(id -u):$(id -g)" \
    --read-only --cap-drop ALL --security-opt no-new-privileges "$@"
}
```

In plain words, it runs the scanner:

- as you, not as an administrator of the computer;
- in a box whose own files cannot be changed;
- with every special permission removed, and no way to gain one.

If you close the terminal, open a new one in the same folder and type the
first line of step 1 and all of step 2 again before you continue. If you had
already done step 3, also type `cd site`.

## 3. Set up

Make two folders that only you can open. One holds the settings, the other
the results. Then start the set-up:

```bash
mkdir -p site/scanent site/scanent-out
chmod 0700 site/scanent site/scanent-out
cd site
scanent -it --network none -v "$PWD/scanent:/etc/scanent" "$IMAGE" init --dir /etc/scanent
```

The set-up asks questions and you type the answers:

- a short name for what is being scanned, such as `acme-prod`;
- for each kind of system, whether you have it, and then which one: a
  directory id, an address, the names of repositories;
- for agent code in folders: a short label, then the path at which **the
  scanner** will see the folder. This is not the folder's place on your
  computer. Type `/estate` (for a second folder, `/estate2`, and so on).
  Step 5 connects your real folder to that path;
- where results go. Press Enter to accept `/out`;
- how often to scan when it runs on a schedule. Press Enter to accept 24
  hours;
- an inventory file. Press Enter for none; step 7 comes back to this;
- whether to send results to an Inflect tenant. Answer `n` unless your
  organisation uses one.

**It never asks for a password, token or key.** If you paste something that
looks like one, it refuses the answer. This step makes no network connection at all, which is
what `--network none` means.

It writes three files into the `scanent` folder:

| File | What it holds |
|---|---|
| `config.json` | The settings: what to read. It holds the **names** of the credentials, never a value |
| `scanent.env` | A list of those names, each waiting for its value |
| `signing-key.pem` | A key made on your computer. Each report is signed with it, so a later change to the report can be detected |

It then prints, for each system you chose, the read-only access to create.

## 4. Create the access, and fill in the values

Create each access as [what-it-reads.md](what-it-reads.md) describes. Then
open `scanent/scanent.env` in a text editor, and put each value after the `=`
on its line. Write the value as it is, with no quotes.

One exception: the Google Cloud key is a file. Copy it into the `scanent`
folder as `gcp-key.json`, and the line reads:

```
GCP_SCANNER_KEY_FILE=/etc/scanent/gcp-key.json
```

If you scan only agent code in folders, there is nothing to fill in.

Keep this file private. It now holds credentials that can read your systems.

## The short way: steps 5 and 6, and a pack to send, in one command

```bash
scanent --env-file scanent/scanent.env \
  -v "$PWD/scanent:/etc/scanent:ro" -v "$PWD/scanent-out:/out" \
  "$IMAGE" assess --config /etc/scanent/config.json
```

This runs the check of step 5; when it says Ready, the scan of step 6; then it
packs that run into one `.zip` to send to whoever the report is for (see
[Sharing a run](../scanner.md#sharing-a-run)). It stops at the first step that
is not right, after printing what that step found, and scans nothing until the
check is ready. Its last lines say where the report and the pack are, and
whether each system was read in full. Then go to step 7.

A warning stops it too. To scan anyway, add `--continue-on-warn`; a failure
always stops it. The note at the top of step 5 about folders applies here as
well.

The steps below do the same one at a time, which is easier to follow the first
time something is not ready.

## 5. Check

**If you scan agent code in folders**, first give each folder to the scanner
as read-only. Add one piece like this to the command below and to the one in
step 6, just before `"$IMAGE"`. Your own folder goes on the left of the
colon, and the path you typed in step 3 goes on the right:

```
-v /srv/agents:/estate:ro
```

Here `/srv/agents` stands for your folder, and `/estate` is the path from
step 3. Without this piece the check fails at `read.permitted`, because the
scanner cannot see the folder.

```bash
scanent --env-file scanent/scanent.env \
  -v "$PWD/scanent:/etc/scanent:ro" -v "$PWD/scanent-out:/out" \
  "$IMAGE" doctor --config /etc/scanent/config.json
```

This is a rehearsal. It tries each access with the smallest read it can, and
prints one line for each check: `PASS`, `WARN`, `FAIL` or `SKIPPED`.
`SKIPPED` means not checked, and the line says why. A line that fails says
what to fix. It writes nothing and changes nothing.

When everything is ready, the last line looks like this. The numbers are your
own:

```
8 passed, 0 warnings, 0 failed, 10 not checked (1 not observable, 9 not applicable). Ready. 10 checks were not checked; each says why above.
```

"Not checked" is never counted as passed.
[read-the-report.md](read-the-report.md#words-the-results-use) says what it
means.

The most common lines that need action:

| The check says | What to do |
|---|---|
| `FAIL credential.present` | A value is missing in `scanent.env` |
| `FAIL host.resolves` or `FAIL reachable` | The computer cannot reach that system. Ask for the address to be opened in the firewall, on port 443 |
| `FAIL authenticated` | The system refused the credential. Check it is the right one and has not expired |
| `FAIL read.permitted` | The credential works but lacks the read-only role the line names. For agent code in folders: the folder was not given to the scanner, or cannot be read. See the note at the top of this step |
| `WARN write.absent` | The credential can change things. Replace it with one that cannot |

## 6. Scan

```bash
scanent --env-file scanent/scanent.env \
  -v "$PWD/scanent:/etc/scanent:ro" -v "$PWD/scanent-out:/out" \
  "$IMAGE" scan --config /etc/scanent/config.json
```

The scanner prints a few lines as it works. One line for each system says
whether it was read in full (`"status":"COMPLETE"`). The last line says the
results were written:

```
{"ts":"…","level":"info","msg":"results written","scan":"<name>-<time>-<id>","dir":"runs/<name>-<time>-<id>","files":8,"removedRuns":0}
```

That last line alone does not mean everything was read. The report says what
was not, at the top.

## 7. Open the report

```bash
cat scanent-out/latest.json
```

This names the newest run. Open the folder `scanent-out/runs/`, then the
folder with that name, then `summary.html`. It opens in any browser and loads
nothing from the internet.

[read-the-report.md](read-the-report.md) explains the page.

### Then: tell it which agents you already know

On a first scan, every agent is shown as unknown to you, because the scanner
has no list of the agents you know about. You can give it one. It is called
an inventory.

The run has already started one for you: `inventory-starter.csv`, beside
`agents.csv`. It lists every agent nothing registers, with the name your
systems give it, a one-line guess at what it does (`summary`, built from what
the scan read: a workflow's steps, a principal's type and keys), and the owner
a source saw, where there was one. The summary is there to help you write the
purpose; the scanner reads it and ignores it. Copy it to
`scanent/inventory.csv`, check each name, fill in each `owner` and `purpose`,
and delete the lines for anything you do not recognise. Until those columns
are filled in, the scanner refuses the file and names the line.

You can also write it by hand. Open `agents.csv` from the run in a
spreadsheet. The first column, `discoveredId`, is the scanner's name for each
agent; `observedName` beside it is the name your systems give it. Make a new
file, `scanent/inventory.csv`, with one line for each agent you recognise:

```
discoveredId,name,owner,purpose,autonomyLevel,dataAccessScope,reversibility,provenance,riskTier,riskAssessedOn
entra:sp:00000000-0000-0000-0000-000000000000,Invoice triage,finance-operations,Sorts incoming invoices into queues,2,WRITE_TENANT_DATA,COMPENSABLE,FIRST_PARTY,MODERATE,2026-09-30
```

- `discoveredId` must be copied exactly.
- `name`, `owner` and `purpose` are required. `owner` can be a team: you do
  not have to write a person's name.
- The last six are optional, but an agent reaches level H1 only with all of
  them. Without them it stays at level H0, even though it is on your list.
  The first four describe the agent, and you give all four or none:

  | Column | What to write |
  |---|---|
  | `autonomyLevel` | How far it acts on its own, as a whole number from 0 to 6. 0: it only suggests to a person. 1: it reads data by itself. 2: it drafts changes that a person approves. 3: it carries out several steps in a row with nobody watching. 4 to 6: more independent still, up to 6, which acts across several systems with nobody watching. Inflect's own register says a level above 3 changes nothing about what an agent can reach today, so 3 is enough unless your organisation uses the higher numbers |
  | `dataAccessScope` | How far into your data it reaches. `NONE`: only what it is handed. `READ_METADATA`: names, counts and dates, not content. `READ_TENANT_DATA`: it reads your content. `WRITE_TENANT_DATA`: it changes your content. `EXTERNAL_EGRESS`: it sends your data outside your organisation |
  | `reversibility` | How hard it is to undo what it does. `REVERSIBLE`: it can be put back as it was. `COMPENSABLE`: it cannot, but something can be done to make up for it. `TERMINAL`: neither, for example a message that has been sent |
  | `provenance` | Who wrote it. `FIRST_PARTY`: your organisation. `THIRD_PARTY`: a supplier |

  The last two are its risk rating (`LOW`, `MODERATE`, `HIGH` or `CRITICAL`)
  and the date of that rating, written like `2026-09-30`, which must be
  within the 365 days before the scan. You give both or neither.

  These are the same descriptions, with the same words, that an Inflect
  tenant keeps for an agent. Write the values exactly as shown, in capitals.

Then open `scanent/config.json` in a text editor, and add this line directly
after the first `{`:

```
"inventory": { "path": "/etc/scanent/inventory.csv" },
```

Run step 6 again. The new report shows what you declared, and always labels
it "declared by the operator": the scanner did not see it for itself.

## Running it again, and comparing

Each scan writes a new folder under `scanent-out/runs/` and changes no older
one. To see what changed between two runs, put the two folder names in place
of `<older>` and `<newer>`:

```bash
scanent --network none -v "$PWD/scanent-out:/out:ro" "$IMAGE" \
  diff /out/runs/<older>/results.json /out/runs/<newer>/results.json
```

[read-the-report.md](read-the-report.md#comparing-two-runs) says how to read
the answer.

## With the launcher zip

From 0.26.0 each release carries `scanent-launcher-<version>.zip`: two short
scripts that type the long `docker run` lines of steps 2 to 6 for you, with
Docker or Podman. `scanent.sh` is for Linux and macOS (Bash), `scanent.ps1`
for Windows (PowerShell, with Docker Desktop or Podman). Each runs one image,
named by its digest, and makes the same choices as step 2: it runs as you, in
a box whose own files cannot be changed, with every special permission
removed, and with no network for each command that needs none.

1. **Download and check it.** Download the zip and its `.sha256`,
   `.sigstore.json` and `.provenance.jsonl`, and check them as
   [../verify-a-release.md](../verify-a-release.md#the-launcher-zip) says.
   With `cosign` installed, the scripts also check the image itself before
   its first run.
2. **Unpack it** and go into its folder:

   ```sh
   unzip scanent-launcher-<version>.zip
   cd scanent-launcher-<version>
   ```

3. **Set up**, as in step 3 above, but every folder you are asked for is the
   folder on **this computer**: type your agent code's own folder (such as
   `/srv/agents`), not `/estate`, and press Enter for the results, which then
   go to an `out` folder beside the settings:

   ```sh
   ./scanent.sh init --dir ~/scanent
   ```

4. **Fill in the values** in `~/scanent/scanent.env`, as in step 4. A Google
   Cloud key file is named by its own path on this computer.
5. **Check, scan and pack**, as in the short way above:

   ```sh
   ./scanent.sh assess --config ~/scanent/config.json
   ```

   `doctor`, `scan`, `share`, `verify` and `diff` run the same way. The report
   is under `~/scanent/out/runs/`, as in step 7.

On Windows, in PowerShell, the same steps are `.\scanent.ps1 init --dir
$HOME\scanent` and `.\scanent.ps1 assess --config $HOME\scanent\config.json`.
The container is Linux, so a folder is written as Linux sees it: `C:\agents`
is `/c/agents` at `init`'s questions.

**How it finds your folders.** Before each run, the script asks the scanner
which folders and files the settings name, with no network, and gives each to
the box at the same path, read-only except the results. It refuses to run,
with exit code 4, when one of them does not exist on this computer. So a
configuration written for steps 3 to 6 above, which names `/estate` and
`/out`, does not work through the scripts; run `init` again through them.

The scripts are short and plain text: read them before you run them. Where
they run, and what each option does, is in the zip's `README.md`.

## On Linux or macOS, without Docker

From 0.26.0 each release carries a zip for Linux on x64
(`scanent-<version>-linux-x64.zip`), Linux on arm64 (`…-linux-arm64.zip`) and
macOS on Apple silicon (`…-darwin-arm64.zip`): Node.js for that system, the
scanner, and a launcher, `scanent`. Nothing is installed and no administrator
is needed. On Linux, Node.js needs glibc 2.28 or later and libstdc++, which
RHEL 8, Debian 10, Ubuntu 20.04 and anything newer have; it does not run on
musl, so not on Alpine.

1. **Download and check it.** Download the zip and its `.sha256`,
   `.sigstore.json` and `.provenance.jsonl` from the release, and check them
   as [../verify-a-release.md](../verify-a-release.md#the-portable-zips) says.
2. **Unpack it with `unzip`**, which keeps the launcher and Node.js
   executable, into a folder of your own:

   ```sh
   unzip scanent-<version>-linux-x64.zip -d ~/scanent-app
   cd ~/scanent-app/scanent-<version>-linux-x64
   ```

3. **Set up**, as in step 3 above. Results go to an `out` folder beside the
   settings unless you name another:

   ```sh
   ./scanent init --dir ~/scanent
   ```

4. **Fill in the values** in `~/scanent/scanent.env`, as in step 4. The
   launcher reads that file on each run that names `--config`, as
   `docker run --env-file` would. A variable already set in your shell wins.
5. **Check, scan and pack**, as in the short way above:

   ```sh
   ./scanent assess --config ~/scanent/config.json
   ```

   `doctor`, `scan`, `share`, `verify` and `diff` run the same way, each
   through `./scanent`. The report is under `~/scanent/out/runs/`, as in
   step 7.

**Run it as an ordinary user**, ideally one kept for scanning: it reads what
that user can read, and needs no root. It warns when started as root.

**What the launcher checks first.** Before every run, `./scanent` checks its
own folder and the settings folder. If a file or folder there is owned by
somebody other than you or root, or can be changed by other users, it refuses
to run, with exit code 4, and prints the `chmod` that fixes it. A folder you
unpacked or created yourself passes as it is.

**On a Mac.** The Node.js inside is Node.js's own build, signed by the
Node.js Foundation. A zip downloaded with a browser carries macOS's
"downloaded from the internet" mark; GitHub's macOS runners ran the unpacked
scanner with that mark set, and nothing asked. If your Mac does refuse it,
`xattr -dr com.apple.quarantine ~/scanent-app` clears the mark, after you
have checked the zip as in step 1.

**What it does not have that the container has**, as on Windows: no file
system it cannot change, no dropped permissions, and no network of its own.
What limits its network is the computer's firewall and proxy; `./scanent hosts
--config …` lists every host it may reach.

## On Windows, without Docker

From 0.25.0 each release carries `scanent-<version>-windows-x64.zip`: Node.js
for Windows, the scanner, and a launcher, `scanent.cmd`. Nothing is installed
and no administrator is needed. It runs on 64-bit Windows 10 or later, or
Windows Server 2016 or later, in Windows PowerShell, which every Windows has.
From 0.29.1 the zip also holds this guide, in its `guide` folder, so it is the
one file to send to a Windows server.

1. **Download and check it.** Download the zip and its `.sha256`,
   `.sigstore.json` and `.provenance.jsonl` from the release, and check them
   as [../verify-a-release.md](../verify-a-release.md#the-portable-zips) says.
2. **Unpack it into a folder of your own**, under your user profile, after
   clearing the "downloaded from the internet" mark:

   ```powershell
   Unblock-File .\scanent-<version>-windows-x64.zip
   Expand-Archive .\scanent-<version>-windows-x64.zip -DestinationPath $HOME\scanent
   cd $HOME\scanent\scanent-<version>-windows-x64
   ```

   Keep the folder near the top of your profile: a few of the paths inside
   are long, and Windows refuses paths over 260 characters unless long paths
   are turned on.
3. **Set up**, as in step 3 above, but with Windows paths. A folder of agent
   code is given as its own path, for example `C:\agents`, and results go to
   an `out` folder beside the settings unless you name another:

   ```powershell
   .\scanent.cmd init --dir $HOME\scanent\estate
   ```

4. **Fill in the values** in `$HOME\scanent\estate\scanent.env`, as in step 4.
   The launcher reads that file on each run that names `--config`. A variable
   already set in your PowerShell session wins over the file.
5. **Check, scan and pack**, as in the short way above:

   ```powershell
   .\scanent.cmd assess --config $HOME\scanent\estate\config.json
   ```

   `doctor`, `scan`, `share`, `verify` and `diff` run the same way, each
   through `.\scanent.cmd`. The report is under `$HOME\scanent\estate\out\runs\`,
   as in step 7.

**What the launcher checks first.** Windows keeps no permission bits on files,
so the scanner cannot check who else can change its settings the way it does
on Linux. Before every run the launcher reads the access lists of its own
folder and of the settings folder instead. If anybody other than you, SYSTEM
or the Administrators group can change either, it refuses to run, with exit
code 4, and prints the `icacls` command that gives the folder back to you
alone. A folder under your own profile passes as it is.

**What it does not have that the container has.** The container runs the
scanner with a file system it cannot change, with no special permissions and,
when you say `--network none`, no network at all. The zip runs it as an
ordinary program in your account: what limits its network is the computer's
firewall and proxy. The scanner makes the same requests either way, and
`scanent.cmd hosts --config …` lists them.

**The launcher scripts are not code-signed.** `scanent.cmd` starts Windows
PowerShell with `-ExecutionPolicy Bypass` for its one script, and nothing
else. Read both files before the first run. If your endpoint protection asks,
the scanner runs as `node.exe` from the `node` folder of the unpacked zip.

## Other ways to run it

The steps above are one scan, by hand, with Docker. The technical pages cover
the rest:

| You want | Read |
|---|---|
| The same steps with Docker or Podman, with no long command lines | [With the launcher zip](#with-the-launcher-zip) |
| On Windows, with no Docker | [On Windows, without Docker](#on-windows-without-docker) |
| On Linux or a Mac, with no Docker | [On Linux or macOS, without Docker](#on-linux-or-macos-without-docker) |
| The same steps with Podman instead of Docker | [../deployment.md](../deployment.md#rootless-docker-and-podman) |
| A scan every day, by itself, with Docker Compose | [../deployment.md](../deployment.md#on-a-schedule-with-compose) |
| To run it in Kubernetes | [../deployment.md](../deployment.md#kubernetes-with-helm) |
| To run it at a site with no internet access | [../deployment.md](../deployment.md#a-site-with-no-internet) |
| To go through a proxy, or to trust your own certificate authority | [../deployment.md](../deployment.md#proxy-and-certificate-authority) |
| Every command and every setting | [../scanner.md](../scanner.md) |

At a site with no internet access the scanner is loaded from a package you
carry in: the air-gapped bundle attached to each release. It is signed, and
its own `verify.sh` checks it before `load.sh` loads anything.
