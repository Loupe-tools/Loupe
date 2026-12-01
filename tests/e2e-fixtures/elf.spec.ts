// ════════════════════════════════════════════════════════════════════════════
// elf.spec.ts — Smoke for the ELF renderer (`src/renderers/elf-renderer.js`).
//
// Mirrors the PE renderer in shape: section listing, hash trio,
// embedded-strings IOC sweep. The fixtures are ordinary system binaries
// (bash, libcairo), so the renderer must not rate them as threats.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  ruleNames,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

test.describe('ELF renderer', () => {
  const ctx = useSharedBundlePage();

  test('bash loads as a benign ELF with a full strings extraction', async () => {
    // bash imports socket + dup2 + execve (for /dev/tcp redirection) and
    // most of libc. That is what a shell is, not a reverse shell: the
    // renderer must not escalate on it.
    const findings = await loadFixture(ctx.page, 'examples/elf/example');
    expect(findings.risk).toBe('low');
    expect(ruleNames(findings)).toContain('Info_Reverse_Shell_Patterns');
    // Expect a sizeable strings extraction.
    expect(findings.iocCount).toBeGreaterThan(20);
    // (Telfhash-style import hash and file-trio hashes are family-
    // clustering metadata, not IOCs — kept in `findings.metadata` only.)
  });

  test('shared object (.so) parses with file-path enumeration', async () => {
    const findings = await loadFixture(ctx.page, 'examples/elf/example.so');
    expect(findings.iocTypes).toContain('File Path');
  });

  test('overlay-zip-elf polyglot loads as ELF first', async () => {
    // The fixture is a valid ELF whose appended overlay is a ZIP —
    // first-pass dispatch picks ELF (the magic at byte 0 wins). The
    // appended archive is found by the embedded-ZIP YARA rule.
    const findings = await loadFixture(ctx.page, 'examples/elf/overlay-zip-elf');
    expect(ruleNames(findings)).toContain('Embedded_ZIP_In_Non_Archive');
  });

  test('riskScore + riskReasons populated for the "Why this risk?" panels', async () => {
    // `BinaryVerdict.summarize` reads `findings.riskScore` to seed the
    // gauge and `findings.riskReasons` to fill the reasons panel, so both
    // must reach the findings object even for a low-risk binary.
    const findings = await loadFixture(ctx.page, 'examples/elf/example');
    expect(typeof findings.riskScore).toBe('number');
    expect(findings.riskScore).toBeGreaterThan(0);
    expect(Array.isArray(findings.riskReasons)).toBe(true);
    expect(findings.riskReasons.length).toBeGreaterThan(0);
    // Each row should have a label and numeric delta — the renderReasons
    // panel sorts by delta descending and shows label + delta + category.
    for (const r of findings.riskReasons) {
      expect(typeof r.label).toBe('string');
      expect(r.label.length).toBeGreaterThan(0);
      expect(typeof r.delta).toBe('number');
    }
  });
});
