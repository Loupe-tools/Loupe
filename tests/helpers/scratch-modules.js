'use strict';
// scratch-modules.js — the source files the scratchpad's pure modules
// (src/scratch-ops.js, src/scratch-recipe.js) need, in bundle order, for
// `loadModules` in the unit tests.

const SCRATCH_MODULES = [
  'src/constants.js',
  'src/util/url-normalize.js',
  'src/ioc-extract.js',
  'src/util/cipher.js',
  'vendor/pako.min.js',
  'src/decompressor.js',
  'src/encoded-content-detector.js',
  'src/decoders/safelinks.js',
  'src/decoders/whitelist.js',
  'src/decoders/entropy.js',
  'src/decoders/xor-bruteforce.js',
  'src/decoders/ioc-extract.js',
  'src/decoder-ioc.js',
  'src/decoders/base64-hex.js',
  'src/decoders/zlib.js',
  'src/decoders/encoding-finders.js',
  'src/decoders/encoding-decoders.js',
  'src/decoders/cmd-obfuscation.js',
  'src/decoders/ps-mini-evaluator.js',
  'src/decoders/js-assembly.js',
  'src/decoders/bash-obfuscation.js',
  'src/decoders/python-obfuscation.js',
  'src/decoders/php-obfuscation.js',
  'src/decoders/applescript-obfuscation.js',
  'src/decoders/script-eval.js',
  'src/decoders/vbs-obfuscation.js',
  'src/decoders/jscript-obfuscation.js',
  'src/decoders/ps-obfuscation.js',
  'src/decoders/cmd-eval.js',
  'src/decoders/interleaved-separator.js',
  'src/scratch-ops.js',
  'src/scratch-recipe.js',
];

function loadScratch() {
  const { loadModules } = require('./load-bundle.js');
  return loadModules(SCRATCH_MODULES, { expose: ['ScratchOps', 'ScratchRecipe', 'EncodedContentDetector', 'PARSER_LIMITS'] });
}

module.exports = { SCRATCH_MODULES, loadScratch };
