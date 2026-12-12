# scanent @VERSION@ launcher

Two scripts that run scanent's container image with Docker or Podman, so you
type `./scanent.sh assess --config scanent/config.json` and not the long
`docker run` line. They run exactly one image, pinned by its digest:

    @IMAGE@

Check the zip and the image before the first run: [VERIFY.md](VERIFY.md).

## Run it

Linux or macOS, with Docker or Podman (Bash 3.2 or later):

    ./scanent.sh init --dir ~/scanent
    # put each credential's value after its "=" in ~/scanent/scanent.env
    ./scanent.sh assess --config ~/scanent/config.json

Windows, with Docker Desktop or Podman, in PowerShell:

    .\scanent.ps1 init --dir $HOME\scanent
    .\scanent.ps1 assess --config $HOME\scanent\config.json

Every command of `scanent help` runs the same way. `--runtime docker` or
`--runtime podman` chooses the runtime (Podman first when both are present);
`--env-file <file>` names another credentials file than the `scanent.env`
beside the configuration.

## What it does on every run

- `--rm --read-only --cap-drop ALL --security-opt no-new-privileges`: the
  same line the documentation gives for `docker run`.
- It runs as you: `--user` with your own ids under Docker, and
  `--userns=keep-id` under Podman, so the files it writes are yours. Under
  rootless Docker it runs as root inside, which is you outside, with no
  capability.
- On a computer with SELinux enforcing, it runs with
  `--security-opt label=disable` and changes no label on your files.
- `init`, `keygen`, `hosts`, `mounts`, `verify`, `diff`, `share` and
  `public-key` run with `--network none`.
- Credentials reach the container only through `--env-file`. The scripts
  never read or print a value; of that file they read only the `NAME_FILE`
  lines, which are paths.

## Paths

The scripts mount every path the configuration names (its own folder, each
code folder, the inventory, each secret file and the results folder) at the
same path inside the container, so the configuration names this computer's
own paths. They ask the scanner which paths those are (`scanent mounts`),
and refuse to run when one does not exist. A missing results folder is made,
readable by you alone.

On Windows the container is Linux, so `C:\Users\you\scanent` is mounted at
`/c/Users/you/scanent`, and a configuration written through `scanent.ps1`
names paths that way: type a code folder at `init`'s questions as
`/c/agents` for `C:\agents`.

A configuration written for the long `docker run` steps (with `/etc/scanent`,
`/estate` and `/out`) names the container's paths, not this computer's. Use it
with those steps, or run `init` again through the launcher.

## Read them first

Both scripts are short and plain. The image they name, and nothing else, is
what runs.
