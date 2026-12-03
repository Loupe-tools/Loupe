#!/usr/bin/env node
'use strict';
// scripts/misc/generate_java_examples.js — the inert Java fixtures in
// examples/java/, built from the sample shapes in
// tests/helpers/java-samples.js (class files written byte by byte by
// tests/helpers/java-class-builder.js: real constant pools, method
// references and Code attributes whose bytecode does not verify, so no
// JVM runs them; hosts are TEST-NET addresses).
//
//   examples/java/stealer-loader.jar   stealer paths posted over HTTP, a
//                                      URLClassLoader on a remote JAR, a shell
//   examples/java/mod-stage-loader.jar a Fabric mod with fractureiser's
//                                      stage-0 shape: a URL built from byte
//                                      arrays, a URLClassLoader by reflection
//   examples/java/plugin-loader.jar    its benign twin: a URLClassLoader over
//                                      the JARs in a local folder
//
// Run from the repo root:
//     node scripts/misc/generate_java_examples.js
const fs = require('node:fs');
const path = require('node:path');
const { SAMPLES, FIXTURES } = require('../../tests/helpers/java-samples.js');

const EXAMPLES = path.join(__dirname, '..', '..', 'examples');
for (const [name, rel] of Object.entries(FIXTURES)) {
  const bytes = SAMPLES[name].build();
  fs.writeFileSync(path.join(EXAMPLES, rel), bytes);
  process.stdout.write(`Wrote examples/${rel}  (${bytes.length} bytes)\n`);
}
