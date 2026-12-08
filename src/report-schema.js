'use strict';
// ════════════════════════════════════════════════════════════════════════════
// report-schema.js — the shape of a report (src/report-model.js), as a JSON
// Schema, and a small validator for it.
//
// Whose words. Every string field carries `x-text`:
//   loupe   Loupe's own words or a value it computed (kinds, labels, rule
//           names, hashes, the reasons a file was not analysed).
//   file    text that came out of the file: names, paths, indicator
//           values, metadata values, bodies (macro source, decoded text).
//           Attacker-controlled; fence it before an LLM reads it.
//   mixed   Loupe's sentence that may quote the file (a detection row, a
//           verdict driver, an indicator note). Treat as file text.
//           A fact group says whose its title and names are (`keys`):
//           `loupe` for most groups a format's fact producer writes
//           (src/report-facts.js), `file` when only the names came out
//           of the file (a version-info block), `mixed` when the title
//           is made from the file's words too (metadata, an SCF section).
//           A YARA rule's name and description are its author's, not the
//           file's: a `mixed` field that carries them says so with
//           `x-text-rule: loupe` (a detection of type YARA Match with a
//           rule, a verdict driver whose source is `yara`).
// `LoupeReportSchema.textOf(path)` answers for a dotted path into a node
// (`indicators.value`, `verdict.drivers.label`, `facts.fields.value`);
// a unit test checks that every string in the schema says which it is.
//
// `LoupeReportSchema.validate(report)` returns a list of problems (empty
// when the report conforms). It implements the subset of JSON Schema this
// file uses: type, enum, const, properties, required,
// additionalProperties, items, minimum and local `$ref`s.
//
// Pure, no DOM.
// ════════════════════════════════════════════════════════════════════════════

const LoupeReportSchema = (() => {
  const S = (text, extra) => Object.assign({ type: 'string', 'x-text': text }, extra || {});
  const SN = (text) => ({ type: ['string', 'null'], 'x-text': text });
  const INT = { type: 'integer', minimum: 0 };
  const INTN = { type: ['integer', 'null'], minimum: 0 };
  const SEV = { enum: ['info', 'low', 'medium', 'high', 'critical'] };
  const TIER = { enum: ['low', 'medium', 'high', 'critical'] };
  const obj = (props, required, more) => Object.assign({
    type: 'object', properties: props, required: required || Object.keys(props), additionalProperties: false,
  }, more || {});
  const ref = (name) => ({ $ref: '#/$defs/' + name });
  const nullable = (schema) => ({ anyOfNull: schema });

  const WHY = ['size', 'unreadable', 'unsupported', 'encrypted', 'inencrypted', 'empty', 'limit', 'depth', 'error', 'payload', 'time', 'unpacktime', 'budget'];

  const SCHEMA = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'loupe-report.schema.json',
    title: 'Loupe report',
    description: 'One analysed file as a tree of artifacts (src/report-model.js).',
    type: 'object',
    properties: {
      schema: { const: 'loupe-report' },
      version: { const: 1 },
      tool: obj({ name: S('loupe'), version: SN('loupe') }),
      limits: obj({ nodes: INT, rows: INT, string: INT, body: INT, bytes: INT }),
      truncated: { type: 'boolean', description: 'Something somewhere was cut to fit the limits.' },
      unavailable: {
        type: 'array',
        description: 'What the program that built this report could not check, and the nodes it concerns. Empty in the page.',
        items: obj({ id: S('loupe'), text: S('loupe'), nodes: { type: 'array', items: S('loupe') } }),
      },
      root: ref('node'),
      bodies: {
        type: 'object',
        description: 'Body text by body id (`<node id>#<key>`).',
        additionalProperties: S('file'),
      },
    },
    required: ['schema', 'version', 'tool', 'limits', 'truncated', 'unavailable', 'root', 'bodies'],
    additionalProperties: false,
    $defs: {
      node: obj({
        id: S('loupe', { description: 'Path-like id: `/`, then one segment per level (a member path, or `@kind:key`).' }),
        parent: SN('loupe'),
        kind: { enum: ['file', 'object', 'macro', 'script', 'decoded', 'stitched'] },
        name: SN('file'),
        label: S('loupe', { description: 'What Loupe calls this node: a format, "VBA module", "Decoded Base64 → text".' }),
        path: SN('file'),
        format: nullable(obj({ id: SN('loupe'), tag: SN('loupe'), label: S('loupe') })),
        size: Object.assign({}, INTN, { description: 'Bytes for a file and an embedded object; characters for a macro, a script and the reassembled script; for a decoded layer, what its decoder counted: the characters of its text, or the bytes it decoded.' }),
        hashes: nullable(obj({ md5: S('loupe'), sha1: S('loupe'), sha256: S('loupe') }, [])),
        analysis: obj({
          status: { enum: ['analysed', 'incomplete', 'part', 'skipped', 'pending'], description: '`incomplete`: analysed, but Loupe could not read part of it (its detections with category `incomplete` say what).' },
          why: { enum: WHY.concat([null]) },
          text: SN('loupe'),
        }),
        severity: { enum: SEV.enum.concat([null]) },
        verdict: nullable(obj({
          tier: TIER,
          rendererTier: { enum: TIER.enum.concat([null]) },
          explained: { type: ['boolean', 'null'] },
          rendererExplained: { type: ['boolean', 'null'] },
          driverCount: INT,
          drivers: { type: 'array', items: obj({
            source: { enum: ['finding', 'reason', 'yara', 'decoded', 'inner', 'incomplete'] },
            severity: SEV,
            label: S('mixed', { 'x-text-rule': 'loupe', description: 'For source `yara`, the rule\'s name.' }),
            detail: Object.assign(SN('mixed'), { 'x-text-rule': 'loupe', description: 'For source `yara`, the rule\'s description.' }),
            node: SN('loupe'),
          }) },
        })),
        reason: SN('mixed'),
        scan: nullable(obj({
          state: { enum: ['pending', 'running', 'done', 'skipped'] },
          why: { enum: WHY.concat([null]) },
          total: INT, analysed: INT, skipped: INT,
          limit: { enum: ['files', 'bytes', 'time', null] },
        })),
        counts: obj({ children: INT, descendants: INT, detections: INT, indicators: INT, bodies: INT }),
        detections: { type: 'array', items: ref('detection') },
        indicators: { type: 'array', items: ref('indicator') },
        facts: { type: 'array', items: ref('facts') },
        bodies: { type: 'array', items: obj({
          id: S('loupe'), key: S('loupe'), label: S('loupe'), lang: SN('loupe'),
          length: INT, kept: INT, truncated: { type: 'boolean' },
        }) },
        truncated: nullable(obj({
          strings: INT, detections: INT, indicators: INT, facts: INT, children: INT,
          bodies: INT, sweep: INT, detail: { type: 'boolean' },
        }, [])),
        children: { type: 'array', items: ref('node') },
      }),
      detection: obj({
        type: S('loupe', { description: 'IOC.YARA, IOC.PATTERN or IOC.INFO.' }),
        severity: SEV,
        rule: SN('loupe'),
        category: SN('loupe'),
        text: S('mixed', { 'x-text-rule': 'loupe', description: 'Loupe\'s sentence, which may quote the file; for a YARA Match with a rule, the rule\'s description.' }),
        note: SN('mixed'),
        from: SN('loupe'),
        restates: Object.assign(SN('mixed'), { description: 'Set by the analyser on a pivot row it made of one of its findings: that finding\'s text, which this row restates.' }),
      }, ['type', 'severity', 'rule', 'category', 'text', 'note', 'from']),
      indicator: obj({
        type: S('loupe', { description: 'An IOC.* type.' }),
        value: S('file'),
        severity: SEV,
        note: SN('mixed'),
        nicelisted: SN('loupe'),
        from: SN('loupe'),
      }),
      facts: obj({
        key: S('loupe'),
        title: S('mixed', { description: 'Loupe\'s words unless `keys` is `mixed`.' }),
        kind: { enum: ['fields', 'table', 'list'] },
        keys: { enum: ['loupe', 'file', 'mixed'], description: 'Whose words the title and the field / column names are: `loupe` both Loupe\'s; `file` the title Loupe\'s, the names the file\'s (a version-info block, a manifest); `mixed` both possibly the file\'s (metadata).' },
        detail: { type: 'boolean', description: 'Reference data (section tables, symbol lists) a reader wants after the bodies.' },
        fields: { type: 'array', items: obj({ key: S('mixed', { description: 'Loupe\'s words when the group\'s `keys` is `loupe`.' }), value: ref('value') }) },
        columns: { type: 'array', items: S('mixed', { description: 'Loupe\'s words when the group\'s `keys` is `loupe`.' }) },
        rows: { type: 'array', items: { type: 'array', items: ref('value') } },
        items: { type: 'array', items: ref('value') },
      }, ['key', 'title', 'kind']),
      value: { type: ['string', 'number', 'boolean', 'null'], 'x-text': 'file' },
    },
  };

  // `anyOfNull` is this file's shorthand for "this schema, or null"; it is
  // written out as JSON Schema `anyOf` in `toJSON()`.
  function expand(s) {
    if (Array.isArray(s)) return s.map(expand);
    if (!s || typeof s !== 'object') return s;
    if (s.anyOfNull) return { anyOf: [expand(s.anyOfNull), { type: 'null' }] };
    const out = {};
    for (const k of Object.keys(s)) out[k] = expand(s[k]);
    return out;
  }

  function typeOk(t, v) {
    switch (t) {
      case 'null': return v === null;
      case 'string': return typeof v === 'string';
      case 'boolean': return typeof v === 'boolean';
      case 'number': return typeof v === 'number' && Number.isFinite(v);
      case 'integer': return Number.isInteger(v);
      case 'array': return Array.isArray(v);
      case 'object': return !!v && typeof v === 'object' && !Array.isArray(v);
      default: return false;
    }
  }

  function check(schema, v, at, errs) {
    if (errs.length > 50) return;
    let s = schema;
    if (s.$ref) s = SCHEMA.$defs[s.$ref.replace('#/$defs/', '')];
    if (s.anyOfNull) {
      if (v === null) return;
      s = s.anyOfNull;
    }
    if ('const' in s && v !== s.const) { errs.push(at + ': must be ' + JSON.stringify(s.const)); return; }
    if (s.enum && !s.enum.includes(v)) { errs.push(at + ': ' + JSON.stringify(v) + ' not in ' + JSON.stringify(s.enum)); return; }
    if (s.type) {
      const types = Array.isArray(s.type) ? s.type : [s.type];
      if (!types.some(t => typeOk(t, v))) { errs.push(at + ': expected ' + types.join('|')); return; }
    }
    if (typeof v === 'number' && typeof s.minimum === 'number' && v < s.minimum) errs.push(at + ': below ' + s.minimum);
    if (Array.isArray(v) && s.items) v.forEach((x, i) => check(s.items, x, at + '[' + i + ']', errs));
    if (v && typeof v === 'object' && !Array.isArray(v) && (s.properties || s.additionalProperties !== undefined)) {
      const props = s.properties || {};
      for (const k of (s.required || [])) if (!(k in v)) errs.push(at + ': missing ' + k);
      for (const k of Object.keys(v)) {
        if (props[k]) check(props[k], v[k], at + '.' + k, errs);
        else if (s.additionalProperties === false) errs.push(at + ': unexpected ' + k);
        else if (s.additionalProperties && typeof s.additionalProperties === 'object') {
          check(s.additionalProperties, v[k], at + '[' + JSON.stringify(k) + ']', errs);
        }
      }
    }
  }

  // What the generic check cannot say: ids are unique and well formed,
  // each fact group carries what its kind says, bodies and nodes agree.
  function checkTree(report, errs) {
    const ids = new Set();
    const walk = (n, parent) => {
      if (!n || typeof n !== 'object') return;
      if (ids.has(n.id)) errs.push(n.id + ': duplicate id');
      ids.add(n.id);
      if (parent === null) {
        if (n.id !== '/' || n.parent !== null) errs.push(n.id + ': the root is `/`');
      } else {
        const pre = parent.id === '/' ? '/' : parent.id + '/';
        const seg = n.id.startsWith(pre) ? n.id.slice(pre.length) : '';
        if (!seg || seg.includes('/') || seg.includes('#')) errs.push(n.id + ': not one segment under ' + parent.id);
        if (n.parent !== parent.id) errs.push(n.id + ': parent is not ' + parent.id);
      }
      for (const g of (n.facts || [])) {
        const need = g.kind === 'fields' ? ['fields'] : g.kind === 'table' ? ['columns', 'rows'] : ['items'];
        for (const k of need) if (!Array.isArray(g[k])) errs.push(n.id + ': fact group ' + g.key + ' has no ' + k);
      }
      for (const b of (n.bodies || [])) {
        if (b.id !== n.id + '#' + b.key) errs.push(n.id + ': body id ' + b.id);
        const t = report.bodies ? report.bodies[b.id] : undefined;
        if (b.kept && typeof t !== 'string') errs.push(b.id + ': body text missing');
        if (typeof t === 'string' && t.length !== b.kept) errs.push(b.id + ': kept length differs');
      }
      if (n.analysis && (n.analysis.status === 'analysed' || n.analysis.status === 'incomplete') && n.kind === 'file' && !n.verdict) errs.push(n.id + ': analysed file without a verdict');
      for (const c of (n.children || [])) walk(c, n);
    };
    walk(report.root, null);
    for (const k of Object.keys(report.bodies || {})) {
      if (!ids.has(k.slice(0, k.lastIndexOf('#')))) errs.push(k + ': body of no node');
    }
  }

  function validate(report) {
    const errs = [];
    check(SCHEMA, report, '$', errs);
    if (!errs.length) checkTree(report, errs);
    return errs;
  }

  // Whose words a field holds, by dotted path into a node
  // (`indicators.value`). `null` for a path the schema does not know or a
  // field that is not text.
  function textOf(path) {
    let s = SCHEMA.$defs.node;
    for (const part of String(path || '').split('.')) {
      while (s && (s.$ref || s.anyOfNull || s.items)) {
        if (s.$ref) s = SCHEMA.$defs[s.$ref.replace('#/$defs/', '')];
        else if (s.anyOfNull) s = s.anyOfNull;
        else s = s.items;
      }
      s = s && s.properties ? s.properties[part] : null;
      if (!s) return null;
    }
    while (s && (s.$ref || s.anyOfNull || s.items)) {
      if (s.$ref) s = SCHEMA.$defs[s.$ref.replace('#/$defs/', '')];
      else if (s.anyOfNull) s = s.anyOfNull;
      else s = s.items;
    }
    return (s && s['x-text']) || null;
  }

  return Object.freeze({
    SCHEMA,
    validate,
    textOf,
    toJSON: () => expand(SCHEMA),
  });
})();

if (typeof window !== 'undefined') window.LoupeReportSchema = LoupeReportSchema;
