/**
 * One Jest project over every package's tests. `@rodnapamet/scanent-contract/*` and
 * `@scanent/report/*` are mapped to source, so the tests run without a prior
 * build.
 */

// pdfkit 0.21 depends on fontkit 3, `linebreak` 2 and `@noble/{ciphers,hashes}`
// 2, each published only as an ES module, and so are fontkit's own `brotli`,
// `dfa`, `unicode-properties` and `unicode-trie`. Node 24 loads them from
// CommonJS natively (`require(esm)`), so the built scanner needs nothing; Jest
// refuses to, so these packages are transformed to CommonJS for the tests only.
// The pattern is tested against the whole path and is unanchored, so a package
// nested under another must have both names on the list. `unicode-properties`
// also reads its data through `import.meta.url`, which has no CommonJS form:
// its `#binary-trie` import is mapped to a shim that reads the same file.
const ESM_ONLY_PACKAGES = 'fontkit|brotli|dfa|unicode-properties|unicode-trie|linebreak|@noble/(?:ciphers|hashes)';

module.exports = {
    testEnvironment: 'node',
    roots: ['<rootDir>/packages'],
    testMatch: ['**/tests/**/*.test.ts'],
    moduleNameMapper: {
        '^@rodnapamet/scanent-contract/(.*)$': '<rootDir>/packages/contract/src/$1',
        '^@scanent/report/(.*)$': '<rootDir>/packages/report/src/$1',
        '^#binary-trie$': '<rootDir>/packages/scanner/tests/setup/unicode-properties-binary-trie.js',
    },
    // Every source file counts, including one no test loads: a file that is
    // never imported would otherwise be absent from the denominator.
    collectCoverageFrom: ['packages/*/src/**/*.ts'],
    coverageDirectory: '<rootDir>/coverage',
    coverageReporters: ['text-summary', 'json-summary', 'lcov'],
    coverageThreshold: {
        global: { statements: 80, branches: 80, functions: 80, lines: 80 },
    },
    transform: {
        '^.+\\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.json' }],
        '^.+\\.m?js$': ['ts-jest', { tsconfig: { allowJs: true, module: 'commonjs', target: 'ES2022', esModuleInterop: true }, diagnostics: false }],
    },
    transformIgnorePatterns: [`node_modules/(?!(${ESM_ONLY_PACKAGES})/)`],
};
