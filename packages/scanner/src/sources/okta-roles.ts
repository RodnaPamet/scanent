/**
 * WHETHER AN OKTA TOKEN CAN WRITE — read from the token user's admin roles.
 *
 * An SSWS token acts as the administrator who created it, with that person's
 * roles. So "can this token write?" is "which admin roles does its user hold?",
 * and Okta answers that with two GETs: the current token (which names its
 * user), then that user's role assignments. Both are declared reads; nothing is
 * written to find out.
 *
 * Only the doctor's preflight asks. Its answer is one of three:
 *
 *   • READ_ONLY — every role is one Okta documents as reading only.
 *   • WRITE — some role is one Okta documents as changing the org. Named, with
 *     the fix.
 *   • NOT_OBSERVABLE — the reads were refused, the answer was not a role list,
 *     or a role is custom or unknown here, so its permissions are not shown by
 *     this read. A custom role is never guessed to be read-only.
 *
 * The roles read is not the source's read: a refusal of it does not fail the
 * preflight, because the source can still be read. It is reported as not
 * observable, with the refusal named.
 */
import { SourceReadError, type SourceContext, type WriteObservation } from '../source';

/** The token the request carries: its `userId` names the administrator it acts as. */
export const OKTA_CURRENT_TOKEN_PATH = '/api/v1/api-tokens/current';
/** That administrator's role assignments. `{user}` is one Okta user id. */
export const OKTA_USER_ROLES_PATH = '/api/v1/users/{user}/roles';

/** Okta's standard roles that read only. */
export const OKTA_READ_ONLY_ROLE_TYPES: readonly string[] = ['READ_ONLY_ADMIN', 'REPORT_ADMIN'];

/** Okta's standard roles that change the org: any one of them makes the token a writer. */
export const OKTA_WRITE_ROLE_TYPES: readonly string[] = [
    'ACCESS_CERTIFICATIONS_ADMIN',
    'ACCESS_REQUESTS_ADMIN',
    'API_ACCESS_MANAGEMENT_ADMIN',
    'APP_ADMIN',
    'GROUP_MEMBERSHIP_ADMIN',
    'HELP_DESK_ADMIN',
    'MOBILE_ADMIN',
    'ORG_ADMIN',
    'SUPER_ADMIN',
    'USER_ADMIN',
];

/** What to confirm by hand when the reads cannot say. */
export const OKTA_ROLE_VERIFY = "confirm in Security, Administrators that the token's user holds the Read-only Administrator role only";

const OKTA_ID = /^[0-9A-Za-z]{1,64}$/;

/** The role list Okta returned, judged. Pure: the reads are `oktaTokenWriteObservation`'s. */
export function classifyOktaRoles(body: unknown): WriteObservation {
    if (!Array.isArray(body)) return { state: 'NOT_OBSERVABLE', verify: `Okta's answer was not a role list; ${OKTA_ROLE_VERIFY}` };
    const types: string[] = [];
    for (const role of body) {
        const type = (role as { type?: unknown } | null)?.type;
        // A role with no readable type is a role of unknown reach.
        types.push(typeof type === 'string' && /^[A-Z_]{1,64}$/.test(type) ? type : 'UNKNOWN');
    }
    if (types.length === 0) return { state: 'NOT_OBSERVABLE', verify: `Okta listed no role for the token's user; ${OKTA_ROLE_VERIFY}` };
    const distinct = [...new Set(types)].sort();
    const writes = distinct.filter((t) => OKTA_WRITE_ROLE_TYPES.includes(t));
    if (writes.length > 0) {
        return { state: 'WRITE', names: writes, fix: "assign the token's user the Read-only Administrator role only, or create the token as a user who holds only that role" };
    }
    const unknown = distinct.filter((t) => !OKTA_READ_ONLY_ROLE_TYPES.includes(t));
    if (unknown.length > 0) {
        return { state: 'NOT_OBSERVABLE', verify: `the token's user also holds ${unknown.join(', ')}, whose permissions this read does not show; ${OKTA_ROLE_VERIFY}` };
    }
    return { state: 'READ_ONLY', detail: `the token's user holds ${distinct.join(', ')} only` };
}

/** The two reads, then the verdict. Never throws for what Okta answered: a refusal is NOT_OBSERVABLE, named. */
export async function oktaTokenWriteObservation(ctx: SourceContext, origin: string, headers: Readonly<Record<string, string>>): Promise<WriteObservation> {
    try {
        const { body: current } = await ctx.http.getJson(`${origin}${OKTA_CURRENT_TOKEN_PATH}`, { origin, headers });
        const user = (current as { userId?: unknown } | null)?.userId;
        if (typeof user !== 'string' || !OKTA_ID.test(user)) {
            return { state: 'NOT_OBSERVABLE', verify: `Okta did not name the token's user; ${OKTA_ROLE_VERIFY}` };
        }
        const { body } = await ctx.http.getJson(`${origin}${OKTA_USER_ROLES_PATH.replace('{user}', encodeURIComponent(user))}`, { origin, headers });
        return classifyOktaRoles(body);
    } catch (err) {
        const status = err instanceof SourceReadError && err.status !== undefined ? ` (HTTP ${err.status})` : '';
        return { state: 'NOT_OBSERVABLE', verify: `reading the token user's roles did not succeed${status}; ${OKTA_ROLE_VERIFY}` };
    }
}
