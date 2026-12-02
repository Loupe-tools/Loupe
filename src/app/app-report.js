'use strict';
// ════════════════════════════════════════════════════════════════════════════
// app-report.js — the shown file's report (src/report-model.js) and the
// "Copy report as JSON" export.
//
// `_reportInput()` collects what the report needs from the App: the
// findings, the detected format, the file's name, size, hashes, magic and
// entropy, and its text when the format is text. Nothing else: the
// builder never reads the DOM, so the same model can be built in Node.
// The members' nodes were captured by the contents scan
// (`src/app/app-inner-scan.js`) and hang off `findings.inner.items`; a
// Timeline's files are its members (`_timelineReportInput`).
// ════════════════════════════════════════════════════════════════════════════

extendApp({

  _reportInput() {
    const f = this.findings;
    if (!f) return null;
    const cr = this.currentResult || {};
    const meta = this._fileMeta || {};
    const id = cr.dispatchId || null;
    // The text a view of this file scans, when it is the file's own text
    // (the formats the contents scan reads as text), or what the renderer
    // says its view shows.
    let text = null;
    if (typeof f._viewText === 'string' && f._viewText) text = f._viewText;
    else if (id && InnerScan.TEXT_FORMATS.has(id) && typeof cr.rawText === 'string') text = cr.rawText;
    return {
      findings: f,
      name: meta.name || '',
      size: typeof meta.size === 'number' ? meta.size : null,
      format: { id, tag: cr.formatTag || null },
      // A folder of dropped files has no bytes of its own to hash.
      hashes: id === 'folder' ? null : (this.fileHashes || null),
      magic: meta.magic ? meta.magic.label : null,
      entropy: typeof meta.entropy === 'number' ? meta.entropy : null,
      text,
    };
  },

  // The report of the shown file, or null when nothing is shown. A
  // Timeline's report has a node for the Timeline and its files as
  // members, each with the node the contents scan captured
  // (src/app/app-timeline-verdict.js).
  _buildReport() {
    const input = this._timelineCurrent ? this._timelineReportInput() : this._reportInput();
    if (!input) return null;
    return LoupeReport.build(input, { version: typeof LOUPE_VERSION !== 'undefined' ? LOUPE_VERSION : null });
  },

  _exportReportJson() {
    const report = this._buildReport();
    if (!report) { this._toast('No file loaded', 'error'); return; }
    this._copyToClipboard(JSON.stringify(report, null, 2));
    const n = LoupeReport.nodeCount(report);
    this._toast(`Report copied as JSON (${n} artifact${n !== 1 ? 's' : ''})`);
  },
});
