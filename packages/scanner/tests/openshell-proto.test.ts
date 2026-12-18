/**
 * The vendored OpenShell protocol is the gateway's own, unchanged (#8).
 *
 * Each file is held to the git blob hash its `PROVENANCE.md` names, which is
 * the hash of the same file at the upstream commit. An edit to a vendored file
 * fails here, and so does a provenance table that drifts from the files.
 */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { OPENSHELL_METHODS, OPENSHELL_PROTO_RELEASE, OPENSHELL_SERVICE } from '../src/http';
import { openShellProtoDir, openShellRoot } from '../src/openshell-grpc';

const DIR = openShellProtoDir();

/** What `git hash-object` prints for a file: SHA-1 over `blob <size>\0` and the bytes. */
function blobSha(bytes: Buffer): string {
    return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
}

/** The provenance table's rows: blob sha, then file. */
function provenanceRows(): [string, string][] {
    const text = readFileSync(join(DIR, 'PROVENANCE.md'), 'utf8');
    return [...text.matchAll(/^\| `([0-9a-f]{40})` \| `([^`]+)` \|/gm)].map((m) => [m[1], m[2]]);
}

describe('the vendored OpenShell protocol', () => {
    it('lives under the release the code names', () => {
        expect(DIR.endsWith(join('proto', 'openshell', OPENSHELL_PROTO_RELEASE))).toBe(true);
        expect(OPENSHELL_PROTO_RELEASE).toBe('v0.1.10');
    });

    it('holds every file to the blob sha its provenance names, and lists every file it ships', () => {
        const rows = provenanceRows();
        expect(rows.map(([, f]) => f).sort()).toEqual(['LICENSE', 'datamodel.proto', 'openshell.proto', 'options.proto', 'sandbox.proto']);
        for (const [sha, file] of rows) expect(`${file} ${blobSha(readFileSync(join(DIR, file)))}`).toBe(`${file} ${sha}`);
        // Nothing beside them but the provenance itself.
        expect(readdirSync(DIR).sort()).toEqual([...rows.map(([, f]) => f), 'PROVENANCE.md'].sort());
    });

    it('names the upstream commit the shas were taken at', () => {
        expect(readFileSync(join(DIR, 'PROVENANCE.md'), 'utf8')).toContain('152c59d3178039e3fbb4a5595f9fff7216a6be92');
    });

    it('defines the service and every method the scanner may call on it', () => {
        const service = openShellRoot().lookupService(OPENSHELL_SERVICE);
        for (const method of OPENSHELL_METHODS) expect(service.methods[method]).toBeDefined();
        // The writes the scanner must never call are on the same service: the
        // reason the scanner's own list, and not the protocol, is the limit.
        for (const write of ['CreateSandbox', 'DeleteSandbox', 'ExecSandbox']) expect(service.methods[write]).toBeDefined();
    });
});
