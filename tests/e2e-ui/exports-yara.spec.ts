// ════════════════════════════════════════════════════════════════════════════
// exports-yara.spec.ts — YARA rule hits reach the exports by name.
//
// A YARA row on `findings.externalRefs` carries its rule name as
// `_yaraRuleName` (`App._updateSidebarWithYara`). The Summary report, the
// STIX bundle and the MISP event are built from those rows, so each one
// must name the rules that matched:
//   • Summary  — a finding line per rule above info ("(YARA rule X)"), the
//                info ones on one "YARA rules (info)" line;
//   • STIX 2.1 — the `YARA:` line of the report SDO's description;
//   • MISP     — one `yara` attribute per rule.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import { gotoBundle, loadFixture, ruleNames } from '../helpers/playwright-helpers';

// `PE_Download_Capability` (high) matches this file.
const DLL = 'examples/pe/signed-example.dll';

test('the Summary, STIX and MISP exports name the YARA rules that matched', async ({ page }) => {
  await gotoBundle(page);
  const rules = ruleNames(await loadFixture(page, DLL));
  expect(rules).toContain('PE_Download_Capability');

  const out = await page.evaluate(async () => {
    type StixObject = { type: string; description?: string };
    type MispAttribute = { type: string; value: string; to_ids: string };
    const app = (window as unknown as {
      app: {
        _buildAnalysisText(budget: number): string;
        _buildStixBundle(): Promise<{ objects: StixObject[] }>;
        _buildMispEvent(): { Event: { Attribute: MispAttribute[] } };
      };
    }).app;
    const stix = await app._buildStixBundle();
    const misp = app._buildMispEvent();
    return {
      summary: app._buildAnalysisText(Infinity),
      stixReport: (stix.objects.find(o => o.type === 'report') || {}).description || '',
      mispYara: misp.Event.Attribute.filter(a => a.type === 'yara'),
    };
  });

  // Summary: every rule named, the high one as a finding of its own.
  const evidence = out.summary.slice(out.summary.indexOf('## Evidence'));
  for (const rule of rules) expect(evidence).toContain(rule);
  expect(evidence).toMatch(/- \*\*high\*\* .*\(YARA rule PE_Download_Capability\)/);
  expect(evidence).not.toContain('YARA Match');

  // STIX: the report description lists every rule once.
  const yaraLine = out.stixReport.split('\n').find(l => l.startsWith('YARA: ')) || '';
  expect(yaraLine.slice('YARA: '.length).split(', ').sort()).toEqual(rules);

  // MISP: one `yara` attribute per rule, not flagged for detection.
  expect(out.mispYara.map(a => a.value).sort()).toEqual(rules);
  expect(out.mispYara.every(a => a.to_ids === '0')).toBe(true);
});
