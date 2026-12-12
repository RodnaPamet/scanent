/**
 * A ZIP archive, written in-house: no dependency, and the same entries always
 * give the same bytes.
 *
 * Only what a share pack needs: regular files, in the order given, each
 * deflated (or stored, when deflating would not make it smaller), names in
 * UTF-8 (general-purpose flag bit 11), one timestamp for every entry, Unix
 * mode 0644 (0755 for an entry marked executable, which the portable zips'
 * launcher and Node binary need), no directories, no extra fields, no comment, no encryption and no
 * ZIP64. A name that is absolute, holds `..`, a backslash or a control
 * character, or repeats another, is refused, so that an archive this writes
 * cannot place a file outside the folder it is unpacked into. Sizes past the
 * classic format's 4 GiB and 65,535 entries are refused rather than written
 * wrong.
 *
 * The format is PKWARE's APPNOTE.TXT: a local header and the data per entry,
 * then the central directory, then the end-of-central-directory record.
 */
import { crc32, deflateRawSync } from 'zlib';

export interface ZipEntry {
    /** A relative path, `/`-separated. */
    readonly name: string;
    readonly content: string | Uint8Array;
    /** Unpack as mode 0755 rather than 0644. Only the portable zips set it. */
    readonly executable?: boolean;
}

const LOCAL_HEADER = 0x04034b50;
const CENTRAL_HEADER = 0x02014b50;
const END_OF_CENTRAL_DIRECTORY = 0x06054b50;
/** 2.0: deflate. */
const VERSION_NEEDED = 20;
/** Made by Unix (3), spec 2.0, so that the external attributes carry a Unix mode. */
const VERSION_MADE_BY = (3 << 8) | 20;
/** Bit 11: the name is UTF-8. */
const FLAG_UTF8 = 0x0800;
const METHOD_STORED = 0;
const METHOD_DEFLATED = 8;
/** A regular file, mode 0644 or 0755, in the high half of the external attributes. */
const EXTERNAL_ATTRIBUTES = (0o100644 << 16) >>> 0;
const EXTERNAL_ATTRIBUTES_EXECUTABLE = (0o100755 << 16) >>> 0;
const MAX_U32 = 0xffffffff;
const MAX_ENTRIES = 0xffff;

export class ZipRefused extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ZipRefused';
    }
}

/** A name an unpacker will put inside its target folder, or a refusal. */
function checkName(name: string): void {
    if (name === '' || name.length > 255) throw new ZipRefused('an entry name is empty or too long');
    if (name.startsWith('/') || name.includes('\\') || [...name].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)) throw new ZipRefused('an entry name is absolute or holds a backslash or a control character');
    if (name.split('/').some((part) => part === '' || part === '.' || part === '..')) throw new ZipRefused('an entry name has an empty, "." or ".." part');
}

/** The MS-DOS date and time of `when` (UTC), as the format stores them; 1980-01-01 at the earliest. */
export function dosDateTime(when: Date): { readonly date: number; readonly time: number } {
    const year = when.getUTCFullYear();
    if (year < 1980) return { date: (1 << 5) | 1, time: 0 };
    if (year > 2107) throw new ZipRefused('the timestamp is past what the format can hold');
    return {
        date: ((year - 1980) << 9) | ((when.getUTCMonth() + 1) << 5) | when.getUTCDate(),
        time: (when.getUTCHours() << 11) | (when.getUTCMinutes() << 5) | Math.floor(when.getUTCSeconds() / 2),
    };
}

/** The archive of `entries`, every one stamped `when`. */
export function zipArchive(entries: readonly ZipEntry[], when: Date): Buffer {
    if (entries.length > MAX_ENTRIES) throw new ZipRefused('too many entries for the format');
    const seen = new Set<string>();
    const { date, time } = dosDateTime(when);
    const parts: Buffer[] = [];
    const central: Buffer[] = [];
    let offset = 0;
    for (const entry of entries) {
        checkName(entry.name);
        if (seen.has(entry.name)) throw new ZipRefused('two entries have the same name');
        seen.add(entry.name);
        const data = typeof entry.content === 'string' ? Buffer.from(entry.content, 'utf8') : Buffer.from(entry.content);
        const name = Buffer.from(entry.name, 'utf8');
        const deflated = deflateRawSync(data, { level: 9 });
        const stored = deflated.byteLength >= data.byteLength;
        const body = stored ? data : deflated;
        const crc = crc32(data) >>> 0;
        if (data.byteLength > MAX_U32 || offset > MAX_U32) throw new ZipRefused('the archive would be larger than the format can hold');

        const local = Buffer.alloc(30);
        local.writeUInt32LE(LOCAL_HEADER, 0);
        local.writeUInt16LE(VERSION_NEEDED, 4);
        local.writeUInt16LE(FLAG_UTF8, 6);
        local.writeUInt16LE(stored ? METHOD_STORED : METHOD_DEFLATED, 8);
        local.writeUInt16LE(time, 10);
        local.writeUInt16LE(date, 12);
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(body.byteLength, 18);
        local.writeUInt32LE(data.byteLength, 22);
        local.writeUInt16LE(name.byteLength, 26);
        local.writeUInt16LE(0, 28);

        const header = Buffer.alloc(46);
        header.writeUInt32LE(CENTRAL_HEADER, 0);
        header.writeUInt16LE(VERSION_MADE_BY, 4);
        header.writeUInt16LE(VERSION_NEEDED, 6);
        header.writeUInt16LE(FLAG_UTF8, 8);
        header.writeUInt16LE(stored ? METHOD_STORED : METHOD_DEFLATED, 10);
        header.writeUInt16LE(time, 12);
        header.writeUInt16LE(date, 14);
        header.writeUInt32LE(crc, 16);
        header.writeUInt32LE(body.byteLength, 20);
        header.writeUInt32LE(data.byteLength, 24);
        header.writeUInt16LE(name.byteLength, 28);
        // Extra field, comment, disk number and internal attributes: all zero.
        header.writeUInt32LE(entry.executable === true ? EXTERNAL_ATTRIBUTES_EXECUTABLE : EXTERNAL_ATTRIBUTES, 38);
        header.writeUInt32LE(offset, 42);

        parts.push(local, name, body);
        central.push(header, name);
        offset += local.byteLength + name.byteLength + body.byteLength;
    }
    const directory = Buffer.concat(central);
    if (offset > MAX_U32 || offset + directory.byteLength > MAX_U32) throw new ZipRefused('the archive would be larger than the format can hold');
    const end = Buffer.alloc(22);
    end.writeUInt32LE(END_OF_CENTRAL_DIRECTORY, 0);
    end.writeUInt16LE(entries.length, 8);
    end.writeUInt16LE(entries.length, 10);
    end.writeUInt32LE(directory.byteLength, 12);
    end.writeUInt32LE(offset, 16);
    return Buffer.concat([...parts, directory, end]);
}
