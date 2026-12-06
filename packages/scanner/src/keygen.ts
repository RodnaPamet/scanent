/**
 * `scanent keygen` — the Ed25519 signing key, made here so a first run needs no
 * second tool, and its optional ML-DSA-65 key (docs/design/hybrid-signatures.md).
 *
 * The private key is written to a NEW file (exclusive create, mode 0600) and
 * goes nowhere else: it is never printed, never logged and never returned.
 * What comes back is the raw public key in hex, the value `public-key`
 * prints. An existing file is refused, and there is no overwrite: replacing a
 * signing key silently would orphan every earlier report's signature.
 *
 * The ML-DSA-65 key is a second PKCS#8 block in the same file. With it, every
 * report is signed with both keys. `addMlDsaKey` appends one to an existing
 * file and changes nothing else in it, so the Ed25519 key, the key's identity,
 * stays the same; it refuses a file that already holds one.
 */
import { createPublicKey, generateKeyPairSync, type KeyObject } from 'crypto';
import { chmodSync, closeSync, constants, openSync, readFileSync, writeSync } from 'fs';

import { parseReportSigningKeys, rawPublicKeyHexOf } from '@rodnapamet/scanent-contract/harness-contract';

import { rawPublicKeyHex } from './report';

export const SIGNING_KEY_MODE = 0o600;

const KEYGEN_MESSAGES = {
    EXISTS: 'the signing key file already exists; it was not replaced',
    NOT_WRITTEN: 'the signing key could not be written',
    NOT_A_KEY_FILE: 'the file is not a signing key file scanent can read (one Ed25519 key, at most one ML-DSA-65 key)',
    HAS_ML_DSA: 'the signing key file already holds an ML-DSA-65 key; it was not changed',
} as const;

export class KeygenError extends Error {
    constructor(
        readonly reason: keyof typeof KEYGEN_MESSAGES,
        readonly code?: string,
    ) {
        super(reason === 'NOT_WRITTEN' ? `${KEYGEN_MESSAGES.NOT_WRITTEN}${code ? ` (${code})` : ''}` : KEYGEN_MESSAGES[reason]);
        this.name = 'KeygenError';
    }
}

/**
 * Create a signing key at `path`, which must not exist: Ed25519, and with
 * `mlDsa` an ML-DSA-65 key beside it. Returns the raw public keys in hex.
 */
export function generateSigningKey(
    path: string,
    options: { readonly mlDsa?: boolean } = {},
): { readonly publicKeyHex: string; readonly mlDsaPublicKeyHex?: string } {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const ml = options.mlDsa ? generateKeyPairSync('ml-dsa-65') : null;
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() + (ml ? pkcs8Pem(ml.privateKey) : '');
    let fd: number;
    try {
        fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, SIGNING_KEY_MODE);
    } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        throw new KeygenError(code === 'EEXIST' ? 'EXISTS' : 'NOT_WRITTEN', typeof code === 'string' ? code : undefined);
    }
    try {
        writeSync(fd, pem);
    } finally {
        closeSync(fd);
    }
    // The mode whatever the umask was.
    chmodSync(path, SIGNING_KEY_MODE);
    return { publicKeyHex: rawPublicKeyHex(publicKey), ...(ml ? { mlDsaPublicKeyHex: rawPublicKeyHexOf(ml.publicKey) } : {}) };
}

function pkcs8Pem(key: KeyObject): string {
    return key.export({ type: 'pkcs8', format: 'pem' }).toString();
}

/**
 * Add an ML-DSA-65 key to the signing key file at `path`, which must hold one
 * Ed25519 key and no ML-DSA-65 key. The new block is appended; nothing already
 * in the file is rewritten. Returns the raw public keys in hex.
 */
export function addMlDsaKey(path: string): { readonly publicKeyHex: string; readonly mlDsaPublicKeyHex: string } {
    let fd: number;
    try {
        fd = openSync(path, constants.O_RDWR | constants.O_APPEND | constants.O_NOFOLLOW);
    } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        throw new KeygenError('NOT_WRITTEN', typeof code === 'string' ? code : undefined);
    }
    try {
        let keys: ReturnType<typeof parseReportSigningKeys>;
        try {
            keys = parseReportSigningKeys(readFileSync(fd, 'utf8'));
        } catch {
            throw new KeygenError('NOT_A_KEY_FILE');
        }
        if (keys.mlDsa65) throw new KeygenError('HAS_ML_DSA');
        const ml = generateKeyPairSync('ml-dsa-65');
        writeSync(fd, pkcs8Pem(ml.privateKey));
        return { publicKeyHex: rawPublicKeyHex(createPublicKey(keys.ed25519)), mlDsaPublicKeyHex: rawPublicKeyHexOf(ml.publicKey) };
    } finally {
        closeSync(fd);
    }
}
