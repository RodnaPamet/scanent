/**
 * `scanent mounts`: the host paths one configuration needs, for a launcher
 * that runs the scanner in a container (#104).
 *
 * The launcher (`deploy/launcher/scanent.sh`, `scanent.ps1`) mounts each path
 * at the same path inside the container, so a configuration written through
 * it names the computer's own paths and reads the same in the container, in a
 * portable zip and on the host. It asks this command rather than reading the
 * configuration itself, so that there is one parser of it: this one.
 *
 * Offline and read-only: the configuration is parsed, and of the environment
 * only the `<NAME>_FILE` variables of the credentials it names are read, and
 * `NODE_EXTRA_CA_CERTS`. A credential's value is never read here.
 */
import { dirname, resolve } from 'path';

import { credentialEnvNames, type ScannerConfig } from './config';
import { isSecretFilePath } from './secrets';

export type MountAccess = 'ro' | 'rw';

export interface Mount {
    /** The absolute path, on the host and in the container alike. */
    readonly path: string;
    readonly access: MountAccess;
    /** What needs it, for the person reading the launcher's output. */
    readonly why: string;
}

export const MOUNTS_SCHEMA = 'scanent-mounts/1';
export const MOUNTS_FORMATS = ['json', 'lines'] as const;
export type MountsFormat = (typeof MOUNTS_FORMATS)[number];

export class MountsRefused extends Error {}

/**
 * Every path the configuration at `configPath` needs: its own folder and the
 * estate's paths read-only, the output folder writable. A path named twice is
 * listed once, writable if anything needs to write it.
 */
export function mountsFor(
    config: ScannerConfig,
    env: NodeJS.ProcessEnv,
    opts: { readonly configPath: string; readonly out?: string | null },
): Mount[] {
    const found: Mount[] = [{ path: dirname(resolve(opts.configPath)), access: 'ro', why: 'the configuration' }];
    for (const source of config.sources) {
        if (source.kind === 'code') {
            for (const root of source.roots) found.push({ path: root.path, access: 'ro', why: `code root ${root.label}` });
        } else if (source.kind === 'runtime' && source.product === 'openshell') {
            found.push({ path: source.caFile, access: 'ro', why: 'the OpenShell gateway CA' });
            found.push({ path: source.certFile, access: 'ro', why: 'the OpenShell client certificate' });
            found.push({ path: source.keyFile, access: 'ro', why: 'the OpenShell client key' });
        }
    }
    if (config.inventory !== undefined) found.push({ path: config.inventory.path, access: 'ro', why: 'the inventory' });
    for (const output of config.outputs ?? []) if (output.kind === 'file') found.push({ path: output.dir, access: 'rw', why: 'the output folder' });
    if (opts.out !== undefined && opts.out !== null) found.push({ path: opts.out, access: 'rw', why: 'the output folder (--out)' });
    for (const name of new Set([...credentialEnvNames(config), 'NODE_EXTRA_CA_CERTS'])) {
        const variable = name === 'NODE_EXTRA_CA_CERTS' ? name : `${name}_FILE`;
        const file = env[variable];
        if (file === undefined || file === '') continue;
        if (!isSecretFilePath(file)) throw new MountsRefused(`${variable} is not an absolute path with no .. segment and no control character`);
        found.push({ path: file, access: 'ro', why: name === 'NODE_EXTRA_CA_CERTS' ? 'the extra certificate authorities' : `the file of ${name}` });
    }
    const byPath = new Map<string, Mount>();
    for (const m of found) {
        const seen = byPath.get(m.path);
        if (seen === undefined || (seen.access === 'ro' && m.access === 'rw')) byPath.set(m.path, m);
    }
    return [...byPath.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** JSON for the PowerShell launcher; one `<ro|rw>\t<path>` line each for the shell one. */
export function renderMounts(mounts: readonly Mount[], format: MountsFormat): string {
    if (format === 'lines') return mounts.map((m) => `${m.access}\t${m.path}\n`).join('');
    return `${JSON.stringify({ schema: MOUNTS_SCHEMA, mounts }, null, 2)}\n`;
}
