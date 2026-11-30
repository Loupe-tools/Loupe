// ════════════════════════════════════════════════════════════════════════════
// macro-dropper.spec.ts — the Office VBA pipeline end to end
// (`src/rules/office-macros.yar`, src/vba-project.js, src/vba-utils.js).
//
// Both fixtures come from `scripts/misc/generate_macro_dropper_docm.py`
// and carry a real vbaProject.bin: a CFB file whose module source is
// MS-OVBA-compressed, deflated inside the .docm like a file Word saved.
// The macros are inert (stand-in p-code).
//
//   macro-dropper.docm — Loupe must decompress the module source, show it,
//     and append it to the YARA input (vbaYaraBuffer). The VBA rules key
//     on `Attribute VB_Name`, which only appears in decompressed source, so
//     every rule below firing proves that path works.
//   vba-stomped.docm — the module's source is only Attribute lines while
//     its p-code holds a PowerShell download; VbaProject flags stomping
//     (T1564.007) as a critical Pattern IOC.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  dumpResult,
  ruleNames,
  isRiskAtLeast,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

// Every VBA_* rule except VBA_DDE_Field_Injection (a document-content
// rule). Order matches `src/rules/office-macros.yar`.
const TARGETED_VBA_RULES = [
  'VBA_AutoExec_Trigger',
  'VBA_Shell_Execution',
  'VBA_Download_Capability',
  'VBA_Obfuscation_Techniques',
  'VBA_PowerShell_Invocation',
  'VBA_Environment_Enumeration',
  'VBA_File_System_Write',
  'VBA_Registry_Manipulation',
  'VBA_Scheduled_Task_Persistence',
  'VBA_ActiveX_Control',
  'VBA_MSHTA_Invocation',
  'VBA_Certutil_Decode',
  'VBA_Sleep_Delay',
  'VBA_GetObject_WMI',
  'VBA_Shell_Application_Abuse',
  'VBA_NewObject_PowerShell',
  'VBA_WbemDisp_WMI',
];

// Office-relationship rules anchored by the planted
// `attachedTemplate` + `Target="https://..."` in `word/_rels/`.
const TARGETED_OFFICE_RULES = [
  'Office_Remote_Template_Injection',
  'Office_External_Relationship',
  'OOXML_External_Template',
];

test.describe('Office macro-dropper (office-macros.yar cluster)', () => {
  const ctx = useSharedBundlePage();

  test('macro-dropper.docm anchors the full VBA + Office threat cluster', async () => {
    const findings = await loadFixture(
      ctx.page, 'examples/office/macro-dropper.docm');
    const result = await dumpResult(ctx.page);

    // ── 1. Format pin and decompressed source ───────────────────────
    expect(result?.timeline ?? false).toBe(false);
    expect(result?.formatTag).toBe('docx');
    expect(result?.hasYaraBuffer).toBe(true);
    const modules = await ctx.page.evaluate(() =>
      ((window as any).app.findings.modules || []).map((m: any) => ({ name: m.name, source: m.source })));
    expect(modules.map((m: any) => m.name)).toEqual(['ThisDocument']);
    expect(modules[0].source).toContain('Sub AutoOpen()');
    expect(modules[0].source).toContain('End Sub');

    // ── 2. VBA_* rule cluster ─────────────────────────────────────────
    // Every targeted rule must fire. `expect.soft` so a single
    // missing rule surfaces every other gap in the same run rather
    // than masking N-1 failures behind the first.
    const seen = ruleNames(findings);
    const missingVba = TARGETED_VBA_RULES.filter(r => !seen.includes(r));
    expect.soft(
      missingVba,
      `VBA_* rules expected to fire but didn't: ${missingVba.join(', ')}`,
    ).toEqual([]);

    // ── 3. Office_* relationship cluster ─────────────────────────────
    // Driven by the `attachedTemplate` + Target="https://..." pair
    // in `word/_rels/document.xml.rels` (generator plants both).
    const missingOffice = TARGETED_OFFICE_RULES.filter(r => !seen.includes(r));
    expect.soft(
      missingOffice,
      `Office_* rules expected to fire but didn't: ${missingOffice.join(', ')}`,
    ).toEqual([]);

    // ── 4. Structural baseline ───────────────────────────────────────
    expect(seen).toContain('Office_Macro_Project_Present');
    // A Word document is not a PowerPoint add-in.
    expect(seen).not.toContain('PPAM_PPTM_AddIn');

    // ── 5. Risk floor ─────────────────────────────────────────────────
    expect(isRiskAtLeast(findings.risk, 'critical')).toBe(true);
    // Not stomped: source and p-code agree.
    expect(findings.iocs.some(i => /VBA stomping/.test(i.value))).toBe(false);
  });

  test('vba-stomped.docm: p-code without matching source is flagged', async () => {
    const findings = await loadFixture(ctx.page, 'examples/office/vba-stomped.docm');
    const stomp = findings.iocs.filter(i => /VBA stomping/.test(i.value));
    expect(stomp.length).toBe(1);
    expect(stomp[0].type).toBe('Pattern');
    expect(stomp[0].value).toContain('ThisDocument');
    expect(isRiskAtLeast(findings.risk, 'critical')).toBe(true);
    // The decoy source has no code, so no VBA behaviour rule fires.
    expect(ruleNames(findings).filter(r => r.startsWith('VBA_'))).toEqual([]);
  });
});
