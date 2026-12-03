// ════════════════════════════════════════════════════════════════════════════
// java.spec.ts — Smoke for Java-shaped fixtures
// (.class direct, .jar / .war / .ear archives).
//
// `.class` is dispatched via the `JavaClass` magic-bytes route to the
// jar renderer's single-class peek. `.war` / `.ear` are essentially
// JARs (themselves ZIPs) and route via the renderer-registry's
// extension fallback to the archive viewer with the
// `Info_Contains_Java_JAR` rule firing on the inner content.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  isRiskAtLeast,
  ruleNames,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

test.describe('Java renderer', () => {
  const ctx = useSharedBundlePage();

  test('standalone .class file routes to JAR peek', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/Example.class');
    // The jar renderer fires `Info_Contains_Java_Class` on the
    // single-class peek (CAFEBABE is not read as a Mach-O fat header).
    expect(ruleNames(findings)).toContain('Info_Contains_Java_Class');
  });

  // example.jar is the open-source Wurst Minecraft client: it uses
  // reflection, ciphers, HTTP and Minecraft's session API, as clients do,
  // and nothing in one class does what malware does, so low. The view
  // lists what the analyser found.
  test('plain .jar enumerates entries + URL strings', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.jar');
    expect(findings.iocTypes).toContain('URL');
    expect(findings.iocTypes).toContain('Domain');
    expect(findings.risk).toBe('low');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
    expect(findings.iocs.some(i => /^Uses: /.test(i.value))).toBe(true);
    const pane = await ctx.page.locator('.jar-findings-pane').innerText();
    expect(pane).toMatch(/Uses \(listed, not rated/i);
  });

  test('.war routes via archive viewer', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.war');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
  });

  test('.ear routes via archive viewer', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.ear');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
  });

  // A mod with fractureiser's stage-0 shape, and its benign twin: the
  // verdict and the view's findings pane say the same thing.
  test('mod-stage-loader.jar: remote class loading, shown in the view', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/mod-stage-loader.jar');
    expect(findings.risk).toBe('high');
    const why = (findings.verdict?.drivers || []).map(d => d.label).join(' | ');
    expect(why).toMatch(/Loads classes from a remote URL and runs them \(com\.example\.coolmod\.CoolMod\)/);
    const pane = await ctx.page.locator('.jar-findings-pane').innerText();
    expect(pane).toContain('Loads classes from a remote URL and runs them');
    expect(pane).toContain('com.example.coolmod.CoolMod');
  });

  test('plugin-loader.jar: a URLClassLoader over a local folder is low', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/plugin-loader.jar');
    expect(findings.risk).toBe('low');
  });

  // Class files are deflated; the Java rules see each class's calls and
  // strings through the JAR's augmented YARA input.
  test('stealer-loader.jar: stealer paths, remote class loading, shell', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/stealer-loader.jar');
    const rules = ruleNames(findings);
    for (const r of ['Java_Credential_Theft', 'Java_Remote_ClassLoader', 'Java_Command_Execution']) {
      expect.soft(rules, r).toContain(r);
    }
    expect(isRiskAtLeast(findings.risk, 'high')).toBe(true);
    const why = (findings.verdict?.drivers || []).map(d => d.label).join(' | ');
    expect(why).toMatch(/Reads credential stores/);
    expect(why).toMatch(/Loads classes from a remote URL/);
  });
});
