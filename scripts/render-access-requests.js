// Writes docs/engagement/access-request-templates.md from the access pack
// `scanent init --draft` writes (packages/scanner/src/init/access-pack.ts),
// for the example estate in deploy/examples/everything.answers.json, so the
// published templates and a real pack cannot disagree.
// Run `npm run build` first: this requires the compiled modules.
// A test compares the committed file with the same rendering.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const dist = path.join(__dirname, '..', 'packages', 'scanner', 'dist', 'init');
if (!fs.existsSync(path.join(dist, 'access-pack.js'))) {
    process.stderr.write('scanent is not built yet: run `npm run build` first.\n');
    process.exit(2);
}
const { renderRequestsMarkdown } = require(path.join(dist, 'access-pack.js'));
const { parseInitAnswers } = require(path.join(dist, 'answers.js'));
const { planInit } = require(path.join(dist, 'plan.js'));
const answers = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'deploy', 'examples', 'everything.answers.json'), 'utf8'));
fs.writeFileSync(path.join(__dirname, '..', 'docs', 'engagement', 'access-request-templates.md'), renderRequestsMarkdown(planInit(parseInitAnswers(answers)).config));
