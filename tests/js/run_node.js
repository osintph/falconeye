// Runs tests/js/casefile_harness.js under Node (v3.40.1), with the globals that
// macOS JavaScriptCore's jsc provides: load(), readFile(), print() and the script
// arguments. Every file is evaluated with vm.runInThisContext, so they share one
// global scope the way <script> tags do in a browser. No npm packages: Node's
// standard library only, so Ubuntu's apt "nodejs" is enough.
// Usage: node run_node.js <harness.js> <arg>...   No em dashes in this file.
'use strict';
const fs = require('fs');
const vm = require('vm');

const [harness, ...args] = process.argv.slice(2);
globalThis.print = (...a) => console.log(...a);
globalThis.load = f => vm.runInThisContext(fs.readFileSync(f, 'utf8'), { filename: f });
globalThis.readFile = (f, mode) => (mode === 'binary' ? new Uint8Array(fs.readFileSync(f)) : fs.readFileSync(f, 'utf8'));
globalThis.scriptArgs = args;
globalThis.FE_JS_ENGINE = 'node ' + process.version;
vm.runInThisContext(fs.readFileSync(harness, 'utf8'), { filename: harness });
