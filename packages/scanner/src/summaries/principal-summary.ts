/**
 * WHAT A DIRECTORY OR CLOUD PRINCIPAL PRESUMABLY IS — one line for
 * `inventory-starter.csv`, built from what the `entra-sp` and `gcp-sa` sources
 * already read: the principal's type, the credentials it signs in with, and,
 * for Google, the well-known shapes of the default accounts' addresses. Neither
 * source reads permissions or roles, and the line says so: what a principal
 * can do is decided there, and the person filling in the inventory knows it
 * better than any table here. PURE.
 */
import type { ObservedCredential } from '../source';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** An Entra principal's credentials by kind, read from their references (`…/password/<id>`, `…/certificate/<id>`). */
function entraCredentialWords(credentials: readonly ObservedCredential[]): string {
    const passwords = credentials.filter((c) => c.ref.includes('/password/')).length;
    const certificates = credentials.filter((c) => c.ref.includes('/certificate/')).length;
    const parts = [
        ...(passwords > 0 ? [plural(passwords, 'client secret')] : []),
        ...(certificates > 0 ? [plural(certificates, 'certificate')] : []),
    ];
    return parts.length === 0 ? 'no credential of its own' : parts.join(' and ');
}

export function entraPrincipalSummary(type: 'managed' | 'own-application' | 'third-party', credentials: readonly ObservedCredential[]): string {
    const roles = 'Its Graph and Azure permissions are not read.';
    if (type === 'managed') {
        return `Azure managed identity: presumably an Azure workload (a VM, a function, an app) runs as it, with no secret outside Azure. ${roles}`;
    }
    const who = type === 'own-application' ? 'Application registered in this directory' : "Another organisation's application, consented in this directory";
    return `${who}: presumably a service or integration that signs in as itself, with ${entraCredentialWords(credentials)}. ${roles}`;
}

/** Google's default accounts, by the shape of their address. */
const GCP_DEFAULTS: readonly (readonly [RegExp, string])[] = [
    [/^\d+-compute@developer\.gserviceaccount\.com$/i, 'Compute Engine default account: VMs and other workloads run as it unless given another'],
    [/@appspot\.gserviceaccount\.com$/i, 'App Engine default account: App Engine and some Cloud Functions run as it'],
    [/^firebase-adminsdk-[a-z0-9]+@/i, 'Firebase Admin SDK account: Firebase back-end code runs as it'],
];

export function gcpAccountSummary(email: string | null, project: string, keys: number): string {
    const known = email === null ? undefined : GCP_DEFAULTS.find(([shape]) => shape.test(email));
    const what = known !== undefined ? known[1] : `Service account in project ${project}: a workload or a pipeline presumably acts as it`;
    const how =
        keys === 0
            ? 'No downloadable key, so only workloads Google runs (attached or impersonating) act as it.'
            : `${plural(keys, 'downloadable key')}, so it is presumably also used from outside Google.`;
    return `${what}. ${how} Its roles are not read.`;
}
