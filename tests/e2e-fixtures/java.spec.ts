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

  // example.jar is the open-source Wurst Minecraft client: library-level
  // capabilities (reflection, crypto, networking) only, so medium.
  test('plain .jar enumerates entries + URL strings', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.jar');
    expect(findings.iocTypes).toContain('URL');
    expect(findings.iocTypes).toContain('Domain');
    expect(findings.risk).toBe('medium');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
  });

  test('.war routes via archive viewer', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.war');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
  });

  test('.ear routes via archive viewer', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/example.ear');
    expect(ruleNames(findings)).toContain('Info_Contains_Java_JAR');
  });

  // Class files are deflated; the Java rules see their constant pools
  // through the JAR's augmented YARA input.
  test('stealer-loader.jar: stealer paths, remote class loading, shell', async () => {
    const findings = await loadFixture(ctx.page, 'examples/java/stealer-loader.jar');
    const rules = ruleNames(findings);
    for (const r of ['Java_Credential_Theft', 'Java_Remote_ClassLoader', 'Java_Command_Execution']) {
      expect.soft(rules, r).toContain(r);
    }
    expect(isRiskAtLeast(findings.risk, 'high')).toBe(true);
  });
});
