// ════════════════════════════════════════════════════════════════════════════
// pdf.spec.ts — Smoke for the PDF renderer
// (`src/renderers/pdf-renderer.js`).
//
// Anchor invariants:
//   1. Plain PDF carries an embedded compressed stream and surfaces
//      one or more URLs.
//   2. JS-bearing PDF fires both `PDF_AutoOpen_Action` and
//      `PDF_JavaScript_Execution`; its open-action script is rated for
//      what it does (a message box naming a URL: medium).
//   3. QR-bearing PDF: the PDF page renderer rasterises the page and
//      runs the QR decoder over the bitmap; the decoded URL surfaces
//      via `pushIOC` with its `Domain` sibling.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  dumpResult,
  isRiskAtLeast,
  ruleNames,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

test.describe('PDF renderer', () => {
  const ctx = useSharedBundlePage();

  test('plain PDF parses with URL + Embedded_Compressed_Stream', async () => {
    const findings = await loadFixture(ctx.page, 'examples/pdf/example.pdf');
    expect(findings.iocTypes).toContain('URL');
    expect(ruleNames(findings)).toContain('Embedded_Compressed_Stream');
  });

  test('JS-bearing PDF fires AutoOpen + JavaScript_Execution rules', async () => {
    const findings = await loadFixture(ctx.page, 'examples/pdf/javascript-example.pdf');
    const rules = ruleNames(findings);
    expect(rules).toContain('PDF_AutoOpen_Action');
    expect(rules).toContain('PDF_JavaScript_Execution');
    // The script shows a message box and names a URL in a comment: it runs
    // on open, so it is listed and rated, but it opens nothing.
    expect(findings.iocs.some(i => /runs when the document opens: names http:\/\/evil\.example\.com/.test(i.value))).toBe(true);
    expect(findings.risk).toBe('medium');
  });

  test('QR-bearing PDF decodes the embedded URL', async () => {
    const findings = await loadFixture(ctx.page, 'examples/pdf/qr-example.pdf');
    expect(findings.iocTypes).toContain('URL');
    expect(findings.iocTypes).toContain('Domain');
    // The phishing-QR companion rule must also fire.
    expect(ruleNames(findings)).toContain('PDF_Phishing_QR_Code_Indicators');
    expect(isRiskAtLeast(findings.risk, 'medium')).toBe(true);
  });

  // Catalog, page tree and the /OpenAction script exist only inside a
  // compressed object stream; the raw bytes never mention them.
  test('object-stream PDF: action and script inside /ObjStm are found', async () => {
    const findings = await loadFixture(ctx.page, 'examples/pdf/objstm-javascript.pdf');
    const rules = ruleNames(findings);
    for (const r of ['PDF_AutoOpen_Action', 'PDF_JavaScript_Execution', 'PDF_JavaScript_Suspicious_API']) {
      expect.soft(rules, r).toContain(r);
    }
    expect(findings.iocs.some(i => /runs when the document opens: launches an attachment/.test(i.value))).toBe(true);
    expect(isRiskAtLeast(findings.risk, 'high')).toBe(true);
  });

  // Needing a password is a limit of the analysis, not evidence: medium.
  test('password-protected PDF keeps the PDF view and is flagged', async () => {
    const findings = await loadFixture(ctx.page, 'examples/pdf/password-protected.pdf');
    const result = await dumpResult(ctx.page);
    expect(result?.formatTag).toBe('pdf');
    expect(findings.iocs.some(i => /Analysis incomplete: the PDF needs a password to open/.test(i.value))).toBe(true);
    expect(findings.risk).toBe('medium');
    expect(await ctx.page.locator('.pdf-locked').count()).toBe(1);
  });
});
