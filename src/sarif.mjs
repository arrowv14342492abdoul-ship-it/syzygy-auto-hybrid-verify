/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure zero-dependency SARIF 2.1.0 emitter for @syzygy-pqc/auto-hybrid-verify.
 */

export function toSarif210(auditResult, rulesCatalog, manifestPath = 'vehicle_hybrid_bundle.json') {
  const levelMap = (finding) => {
    if (finding.status === 'PASS') return 'note';
    if (finding.status === 'WARN') return 'warning';
    return 'error';
  };

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/auto-hybrid-verify',
            organization: 'Syzygy Holdings B.V.',
            version: auditResult.version,
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-auto-hybrid-verify',
            rules: rulesCatalog.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.title} (${r.standard})` },
              defaultConfiguration: {
                level: r.severity === 'MEDIUM' ? 'warning' : 'error',
              },
              properties: {
                module: r.module,
                severity: r.severity,
                standard: r.standard,
              },
            })),
          },
        },
        invocations: [
          {
            executionSuccessful: auditResult.exitCode === 0,
            exitCode: auditResult.exitCode,
            properties: {
              profile: auditResult.profile,
              digestSha512Hex: auditResult.digestSha512Hex,
              digestSha3_512Hex: auditResult.digestSha3_512Hex,
            },
          },
        ],
        results: auditResult.findings
          .filter((f) => f.status !== 'PASS')
          .map((f) => ({
            ruleId: f.ruleId,
            level: levelMap(f),
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: manifestPath },
                },
              },
            ],
            properties: {
              severity: f.severity,
              standard: f.standard,
              evidence: f.evidence,
            },
          })),
      },
    ],
  };
}
