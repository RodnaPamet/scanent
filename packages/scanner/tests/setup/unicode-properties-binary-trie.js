/**
 * CommonJS stand-in for `unicode-properties`' `#binary-trie` import (its `node`
 * condition, `binaryTrie.node.js`), for the tests only.
 *
 * pdfkit 0.21 → fontkit 3 → unicode-properties 2, which is ESM-only and reads
 * its data file with `new URL('./data.trie', import.meta.url)`. Jest runs
 * CommonJS here, and `import.meta` has no CommonJS form. This returns the same
 * bytes from the same file, located through the package instead. Mapped in
 * jest.config.js (`^#binary-trie$`). The built scanner never sees it: Node 24
 * loads the real module.
 */
const { readFileSync } = require('node:fs');
const path = require('node:path');

const packageDir = path.dirname(require.resolve('unicode-properties'));

exports.getBinaryTrie = function getBinaryTrie() {
    return readFileSync(path.join(packageDir, 'data.trie'));
};
