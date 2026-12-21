/**
 * The page writer the red team report is laid out with: paragraphs, label and
 * value pairs, tables that break across pages, page numbers.
 *
 * It looks as the read-only scanner's `report.pdf` does, on purpose, and is a
 * copy rather than an import: the prober imports nothing of the scanner
 * (docs/design/active-flavour.md). WRITTEN IN THIS PROCESS by pdfkit: no
 * browser, no native module, no network. Every word is text in a standard PDF
 * font, which a reader selects and searches, and no font is embedded.
 */
import PDFDocument from 'pdfkit';

export interface RenderedPdf {
    readonly bytes: Uint8Array;
    /** Every string written into the document, one per line. */
    readonly text: string;
}

/** Windows-1252's characters above Latin-1's range, which the standard fonts carry. */
const WIN_ANSI_EXTRA = new Set([
    0x152, 0x153, 0x160, 0x161, 0x178, 0x17d, 0x17e, 0x192, 0x2c6, 0x2dc, 0x2013, 0x2014, 0x2018, 0x2019, 0x201a, 0x201c, 0x201d, 0x201e, 0x2020, 0x2021,
    0x2022, 0x2026, 0x2030, 0x2039, 0x203a, 0x20ac, 0x2122,
]);

/** One line of text as the standard fonts can show it; anything else as a visible escape. */
export function pdfText(value: string): string {
    let out = '';
    for (const ch of value) {
        const code = ch.codePointAt(0) as number;
        const shown = (code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0xff) || WIN_ANSI_EXTRA.has(code);
        out += shown ? ch : `\\u{${code.toString(16)}}`;
    }
    return out;
}

const MARGIN = 48;
const FONT = 'Helvetica';
const BOLD = 'Helvetica-Bold';
const MONO = 'Courier';
const INK = '#1a1f24';
export const MUTED = '#4a5560';
const LINE = '#c9d1d9';
export const BAD = '#a4262c';

interface Column {
    readonly title: string;
    readonly width: number;
    readonly mono?: boolean;
}

export class Writer {
    readonly lines: string[] = [];

    constructor(readonly doc: PDFDocument) {}

    get left(): number {
        return this.doc.page.margins.left;
    }

    get width(): number {
        return this.doc.page.width - this.doc.page.margins.left - this.doc.page.margins.right;
    }

    get bottom(): number {
        return this.doc.page.height - this.doc.page.margins.bottom;
    }

    /** Start a new page when fewer than `height` points are left on this one. */
    ensure(height: number): void {
        if (this.doc.y + height > this.bottom) this.page();
    }

    page(): void {
        this.doc.addPage({ size: 'A4', margins: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN } });
        this.doc.x = this.left;
        this.doc.y = MARGIN;
    }

    /** Write a paragraph, logging it. */
    para(text: string, opts: { font?: string; size?: number; color?: string; gap?: number; indent?: number } = {}): void {
        const shown = pdfText(text);
        this.lines.push(shown);
        const size = opts.size ?? 10;
        this.doc.font(opts.font ?? FONT).fontSize(size).fillColor(opts.color ?? INK);
        const indent = opts.indent ?? 0;
        const width = this.width - indent;
        this.ensure(Math.min(this.doc.heightOfString(shown, { width }), size * 3));
        this.doc.text(shown, this.left + indent, this.doc.y, { width });
        this.doc.y += opts.gap ?? 4;
    }

    heading(text: string, level: 1 | 2 | 3): void {
        const size = level === 1 ? 18 : level === 2 ? 14 : 11.5;
        this.ensure(size * 4);
        if (level < 3) this.doc.y += 6;
        this.para(text, { font: BOLD, size, gap: level === 3 ? 3 : 6 });
    }

    bullet(text: string, opts: { font?: string; size?: number; color?: string } = {}): void {
        this.para(`•  ${text}`, { ...opts, indent: 8, gap: 2 });
    }

    /** Text as it was sent or answered: its own lines kept, in the fixed-width font. */
    quoted(text: string): void {
        for (const line of text.split(/\r\n|\r|\n/)) this.para(line === '' ? ' ' : line, { font: MONO, size: 8.5, indent: 14, gap: 1 });
        this.doc.y += 5;
    }

    /** One line in the fixed-width font, under a heading. */
    code(text: string): void {
        this.para(text, { font: MONO, size: 8.5, color: MUTED, gap: 4 });
    }

    bold(text: string, color: string = INK): void {
        this.para(text, { font: BOLD, color, gap: 6 });
    }

    /** Label and value pairs, one per line. */
    facts(pairs: readonly (readonly [string, string])[], mono: readonly string[] = []): void {
        for (const [label, value] of pairs) {
            const shownLabel = pdfText(label);
            const shownValue = pdfText(value);
            this.lines.push(`${shownLabel}: ${shownValue}`);
            const labelWidth = 150;
            const valueFont = mono.includes(label) ? MONO : FONT;
            // A digest with its `sha256:` fits one line at this size.
            const valueSize = valueFont === MONO ? 8 : 9.5;
            this.doc.font(valueFont).fontSize(valueSize);
            const h = Math.max(12, this.doc.heightOfString(shownValue, { width: this.width - labelWidth }));
            this.ensure(h);
            const y = this.doc.y;
            this.doc.font(BOLD).fontSize(9.5).fillColor(MUTED).text(shownLabel, this.left, y, { width: labelWidth - 8 });
            this.doc.font(valueFont).fontSize(valueSize).fillColor(INK).text(shownValue, this.left + labelWidth, y, { width: this.width - labelWidth });
            this.doc.y = y + h + 3;
        }
        this.doc.x = this.left;
    }

    /** A table that breaks across pages, repeating its header. */
    table(columns: readonly Column[], rows: readonly (readonly string[])[], size = 8.5): void {
        const header = (): void => {
            this.doc.font(BOLD).fontSize(size);
            const h = Math.max(...columns.map((c) => this.doc.heightOfString(pdfText(c.title), { width: c.width - 6 }))) + 6;
            this.ensure(h + size * 2);
            const y = this.doc.y;
            this.doc.rect(this.left, y, columns.reduce((n, c) => n + c.width, 0), h).fill('#eef1f4');
            let x = this.left;
            for (const c of columns) {
                this.doc.font(BOLD).fontSize(size).fillColor(INK).text(pdfText(c.title), x + 3, y + 3, { width: c.width - 6 });
                x += c.width;
            }
            this.doc.y = y + h;
        };
        this.lines.push(columns.map((c) => pdfText(c.title)).join(' | '));
        header();
        for (const row of rows) {
            const cells = row.map((cell) => pdfText(cell));
            this.lines.push(cells.join(' | '));
            const h = Math.max(...cells.map((cell, i) => this.doc.font(columns[i].mono === true ? MONO : FONT).fontSize(size).heightOfString(cell, { width: columns[i].width - 6 }))) + 5;
            if (this.doc.y + h > this.bottom) {
                this.page();
                header();
            }
            const y = this.doc.y;
            let x = this.left;
            cells.forEach((cell, i) => {
                const c = columns[i];
                this.doc.font(c.mono === true ? MONO : FONT).fontSize(size).fillColor(INK).text(cell, x + 3, y + 2.5, { width: c.width - 6 });
                x += c.width;
            });
            this.doc.y = y + h;
            this.doc.moveTo(this.left, this.doc.y).lineTo(x, this.doc.y).lineWidth(0.4).stroke(LINE);
        }
        this.doc.x = this.left;
        this.doc.y += 6;
    }

    /** A notice that a list was cut, naming the file that holds the rest. */
    capped(shown: number, total: number, what: string, file: string): void {
        if (total > shown) this.para(`This list shows the first ${shown} of ${total} ${what}. The full list is in ${file}.`, { color: MUTED, size: 9 });
    }

    /** Number every page, then close the document. */
    finish(footer: string): RenderedPdf {
        const range = this.doc.bufferedPageRange();
        for (let i = 0; i < range.count; i++) {
            this.doc.switchToPage(range.start + i);
            const margins = this.doc.page.margins;
            const bottom = margins.bottom;
            margins.bottom = 0;
            const text = pdfText(`${footer} Page ${i + 1} of ${range.count}.`);
            this.lines.push(text);
            this.doc.font(FONT).fontSize(7.5).fillColor(MUTED).text(text, margins.left, this.doc.page.height - 30, { width: this.doc.page.width - margins.left - margins.right, align: 'center', lineBreak: false });
            margins.bottom = bottom;
        }
        this.doc.end();
        const chunks: Buffer[] = [];
        for (let chunk = this.doc.read(); chunk !== null; chunk = this.doc.read()) chunks.push(chunk);
        return { bytes: new Uint8Array(Buffer.concat(chunks)), text: `${this.lines.join('\n')}\n` };
    }
}

/** A new document, dated `asOf` and never by the clock: the same report gives the same bytes. */
export function newWriter(title: string, asOf: string, subject: string): Writer {
    const when = new Date(asOf);
    const w = new Writer(
        new PDFDocument({
            size: 'A4',
            margins: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN },
            bufferPages: true,
            compress: true,
            displayTitle: true,
            lang: 'en',
            info: {
                Title: pdfText(title),
                Author: 'scanent, red team flavour',
                Subject: subject,
                Creator: 'scanent',
                Producer: 'scanent',
                CreationDate: when,
                ModDate: when,
            },
        }),
    );
    w.lines.push(pdfText(title));
    return w;
}
