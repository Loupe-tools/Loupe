// ════════════════════════════════════════════════════════════════════════════
// windows-installers.spec.ts — Smoke for Windows installer / package
// formats. Covers MSI, MSIX, AppInstaller (XML), ClickOnce
// (.application + .manifest + malicious variant).
// ════════════════════════════════════════════════════════════════════════════

import { test, expect } from '@playwright/test';
import {
  loadFixture,
  isRiskAtLeast,
  ruleNames,
  useSharedBundlePage,
} from '../helpers/playwright-helpers';

test.describe('Windows installers', () => {
  const ctx = useSharedBundlePage();

  test('MSI installer parses with Pattern + Info rows; being an installer is not a verdict', async () => {
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/example.msi');
    expect(findings.iocTypes).toContain('Pattern');
    expect(findings.iocTypes).toContain('Info');
    expect(findings.risk).toBe('low');
  });

  test('MSI whose custom action downloads and runs PowerShell is critical, and says so', async () => {
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/script-custom-action.msi');
    expect(findings.risk).toBe('critical');
    expect(findings.verdict!.drivers.some(d => /downloads and runs/.test(d.label))).toBe(true);
  });

  test('MSIX package with a hijacked alias and elevation is high', async () => {
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/example.msix');
    // Two independent problems: `powershell.exe` alias + allowElevation.
    expect(findings.risk).toBe('high');
    const rules = ruleNames(findings);
    // Must hit at least one MSIX_* rule.
    expect(rules.some(r => r.startsWith('MSIX_'))).toBe(true);
  });

  test('AppInstaller XML over HTTP from a throwaway host is high', async () => {
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/example.appinstaller');
    const rules = ruleNames(findings);
    expect(rules).toContain('MSIX_AppInstaller_HTTP');
    expect(rules).toContain('MSIX_AppInstaller_Silent_AutoUpdate');
    expect(findings.risk).toBe('high');
  });

  test('benign ClickOnce .application parses with URLs; its assembly version is not an address', async () => {
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/example.application');
    expect(findings.iocTypes).toContain('URL');
    // Its only dotted quad is `version="1.0.0.0"`.
    expect(findings.iocTypes).not.toContain('IP Address');
  });

  test('ClickOnce manifest with a custom permission set is not FullTrust', async () => {
    // One unrestricted IPermission inside a custom PermissionSet is not
    // an unrestricted permission set.
    const findings = await loadFixture(ctx.page, 'examples/windows-installers/example.manifest');
    expect(ruleNames(findings)).not.toContain('ClickOnce_FullTrust_Requested');
    expect(findings.risk).toBe('low');
  });

  test('malicious ClickOnce escalates to critical with override + DDNS rules', async () => {
    const findings = await loadFixture(
      ctx.page, 'examples/windows-installers/malicious-example.application');
    expect(isRiskAtLeast(findings.risk, 'critical')).toBe(true);
    const rules = ruleNames(findings);
    expect(rules).toContain('ClickOnce_AppDomainManager_Override');
    expect(rules).toContain('ClickOnce_FullTrust_Requested');
    // The renderer names the chain that makes it critical.
    expect(findings.verdict!.drivers.some(d => d.severity === 'critical'
      && /AppDomainManager/.test(d.label))).toBe(true);
  });
});
