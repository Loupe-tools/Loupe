'use strict';
// ════════════════════════════════════════════════════════════════════════════
// targets/binary/java-class.fuzz.js
//
// Fuzz the Java class reader and what is built on it:
// `JarRenderer.prototype.analyzeForSecurity` on a class file
// (`JavaClass.read`: the constant pool, member tables, Code attributes and
// BootstrapMethods; `JavaBehaviour.assess`: units, the call graph between
// them, the string rules; `JarRenderer.yaraLines`), and
// `JarRenderer.repair` (the ZIP central-directory walk that undoes the
// tricks the JVM ignores) on every input. Every count, length, index and
// offset in those comes from the file. JSZip is not loaded: a ZIP input
// exercises `repair` and the "could not be read" path.
// ════════════════════════════════════════════════════════════════════════════

const { defineFuzzTarget } = require('../../helpers/harness.js');
const { loadSeeds } = require('../../helpers/seed-corpus.js');

const VALID_RISK = new Set(['low', 'medium', 'high', 'critical']);
const VALID_IOC_VALUES = new Set();

const fuzz = defineFuzzTarget({
  modules: [
    'src/constants.js',
    'src/container-yara.js',
    'src/inner-files.js',
    'src/renderers/java-class.js',
    'src/renderers/java-behaviour.js',
    'src/renderers/jar-renderer.js',
  ],
  expose: ['IOC', 'JarRenderer', 'JavaClass'],
  shims: { atob },

  maxBytes: 2 * 1024 * 1024,
  perIterBudgetMs: 5_000,

  isExpectedError(err) {
    return !!(err && typeof err.message === 'string' && err.message.startsWith('parser-limit:'));
  },

  async onIteration(ctx, data) {
    const { IOC, JarRenderer, JavaClass } = ctx;
    if (!JarRenderer || !JavaClass) throw new Error('harness: JarRenderer not exposed');
    if (VALID_IOC_VALUES.size === 0) for (const v of Object.values(IOC)) VALID_IOC_VALUES.add(v);

    const fixed = JarRenderer.repair(data);
    if (fixed !== null && !(fixed.bytes instanceof Uint8Array && fixed.bytes.length === data.length && Array.isArray(fixed.tricks))) {
      throw new Error('invariant: repair changed the length or returned no tricks');
    }
    const p = JavaClass.read(data);
    if (p !== null && (!Array.isArray(p.strings) || !Array.isArray(p.calls) || !Array.isArray(p.built) || p.built.length > 256)) {
      throw new Error('invariant: JavaClass.read result malformed');
    }

    const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    const findings = await new JarRenderer().analyzeForSecurity(buf, 'fuzz.class');
    if (!findings || typeof findings !== 'object') throw new Error('invariant: analyzeForSecurity returned non-object');
    if (!VALID_RISK.has(findings.risk)) throw new Error(`invariant: findings.risk ${JSON.stringify(findings.risk)} invalid`);
    if (!Array.isArray(findings.externalRefs)) throw new Error('invariant: externalRefs not array');
    for (const ref of findings.externalRefs) {
      if (!ref || typeof ref !== 'object') throw new Error('invariant: externalRef not object');
      if (ref.type !== undefined && !VALID_IOC_VALUES.has(ref.type)) throw new Error(`invariant: externalRef.type ${JSON.stringify(ref.type)} not in IOC.*`);
    }
  },
});

// The example JARs, and class files built the way javac lays them out:
// string concatenation recipes, method handles, longs in the pool,
// switches and `wide` before an array initialiser, a decoding method.
const seeds = loadSeeds({ dirs: ['java'], extensions: ['jar', 'class'], perFileMaxBytes: 256 * 1024, totalMaxBytes: 1024 * 1024, maxSeeds: 8 });
{
  const { EVASIONS } = require('../../../helpers/java-evasions.js');
  for (const name of ['shell-from-concat-recipe', 'class-long-constants-and-switch', 'remote-shell-xor', 'method-reference-exec', 'class-renamed',
    'class-under-directory-name', 'zip-encrypted-flag']) {
    seeds.push(Buffer.from(EVASIONS[name].build()));
  }
}

module.exports = { fuzz, seeds, name: 'java-class' };
