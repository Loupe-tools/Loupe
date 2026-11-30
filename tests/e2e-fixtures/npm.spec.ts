// ════════════════════════════════════════════════════════════════════════════
// npm.spec.ts — Smoke for npm tarball fixtures.
//
// The `.tgz` is dispatched via the gzip-then-tar path. The renderer
// surfaces entry paths as `IOC.FILE_PATH` and runs the suspicious-
// content YARA scan over each entry's text body.
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  isRiskAtLeast,
  ruleNames,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

test.describe('npm tarball renderer', () => {
  const ctx = useSharedBundlePage();

  // npm-example.tgz is the real js-cookie 3.0.5 package: no install hooks,
  // nothing to escalate.
  test('npm-example.tgz enumerates the package without escalating', async () => {
    const findings = await loadFixture(ctx.page, 'examples/npm/npm-example.tgz');
    expect(findings.iocTypes).toContain('File Path');
    expect(findings.iocTypes).toContain('Package Name');
    expect(isRiskAtLeast(findings.risk, 'high')).toBe(false);
  });

  // The hook-script rules read setup.js through the renderer's augmented
  // YARA input (manifest + every script the "scripts" block runs).
  test('malicious-postinstall.tgz: install hooks harvest and beacon', async () => {
    const findings = await loadFixture(ctx.page, 'examples/npm/malicious-postinstall.tgz');
    const rules = ruleNames(findings);
    for (const r of ['Npm_Lifecycle_Hook_Download', 'Npm_Lifecycle_Hook_Eval_Chain', 'Npm_Env_Harvest',
      'Npm_Npmrc_Token_Exfil', 'Npm_Wallet_Scanner', 'Npm_Webhook_Beacon']) {
      expect.soft(rules, r).toContain(r);
    }
    expect(findings.risk).toBe('critical');
  });
});
