#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.some((a) => a === '--format=json' || a === '--format=sarif');
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'auto-hybrid-verify',
        starterSkuId: 'syz-ttr-fleet-pro-mo',
        starterPriceLabel: '€1,850/mo',
        cliffSlug: 'cbam-edip-battery-feb',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/auto-hybrid-verify@1.1.0
 * Commands: audit | selftest | list-rules | version
 * Exit codes: 0 (PASS), 2 (FAIL), 3 (WARN), 64 (CLI_USAGE_ERROR)
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_VERSION,
  RULES_CATALOG,
  VALID_PROFILES,
  runSelftest,
  toCycloneDx16Cbom,
  toSarif210,
  verifyAutoHybridManifest,
} from '../src/index.mjs';

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 2) {
        const key = tok.slice(2, eqIdx);
        const val = tok.slice(eqIdx + 1);
        args[key] = val;
      } else {
        const key = tok.slice(2);
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) {
          args[key] = true;
        } else {
          args[key] = next;
          i += 1;
        }
      }
    } else {
      args._.push(tok);
    }
  }
  return args;
}

function printUsage() {
  console.log(`@syzygy-pqc/auto-hybrid-verify v${PACKAGE_VERSION} (Apache-2.0 · €0 Forever · 1 dep: @noble/post-quantum)
Usage:
  auto-hybrid-verify audit --manifest <file.json> [--profile <${VALID_PROFILES.join('|')}>] [--sarif <out.sarif>] [--cbom <out.json>] [--json <out.json>] [--strict=true|false] [--license <file>] [--quiet]
  auto-hybrid-verify selftest
  auto-hybrid-verify list-rules
  auto-hybrid-verify version`);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] ?? 'help';

  if (cmd === 'version' || args.version) {
    console.log(PACKAGE_VERSION);
    process.exit(0);
  }

  if (cmd === 'list-rules') {
    for (const r of RULES_CATALOG) {
      console.log(`${r.id} [${r.severity}] (${r.module}) — ${r.title} | ${r.standard}`);
    }
    process.exit(0);
  }

  if (cmd === 'selftest') {
    const out = runSelftest();
    console.log(JSON.stringify(out, null, 2));
    process.exit(out.allPassed ? 0 : 2);
  }

  if (cmd === 'audit') {
    const manifestPath = args.manifest;
    if (!manifestPath || typeof manifestPath !== 'string') {
      console.error('ERROR: --manifest <file.json> is required.');
      printUsage();
      process.exit(64);
    }

    let manifest;
    try {
      const raw = fs.readFileSync(path.resolve(manifestPath), 'utf8');
      manifest = JSON.parse(raw);
    } catch (err) {
      console.error(`ERROR: Failed to read/parse manifest JSON "${manifestPath}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(64);
    }

    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
      console.error('ERROR: Manifest root must be a JSON object.');
      process.exit(64);
    }

    const profile = typeof args.profile === 'string' ? args.profile : undefined;
    if (profile !== undefined && !VALID_PROFILES.includes(profile)) {
      console.error(`ERROR: Unsupported profile "${profile}". Supported: ${VALID_PROFILES.join(', ')}`);
      process.exit(64);
    }

    const strict = args.strict === 'false' || args.strict === false ? false : true;
    const result = verifyAutoHybridManifest(manifest, { profile, strict });

    if (typeof args.sarif === 'string') {
      fs.mkdirSync(path.dirname(path.resolve(args.sarif)), { recursive: true });
      fs.writeFileSync(path.resolve(args.sarif), JSON.stringify(toSarif210(result, RULES_CATALOG, manifestPath), null, 2));
    }
    if (typeof args.cbom === 'string') {
      fs.mkdirSync(path.dirname(path.resolve(args.cbom)), { recursive: true });
      fs.writeFileSync(path.resolve(args.cbom), JSON.stringify(toCycloneDx16Cbom(manifest, result), null, 2));
    }
    if (typeof args.json === 'string') {
      fs.mkdirSync(path.dirname(path.resolve(args.json)), { recursive: true });
      fs.writeFileSync(path.resolve(args.json), JSON.stringify(result, null, 2));
    }

    console.log(JSON.stringify(result, null, 2));
    process.exit(result.exitCode);
  }

  if (cmd === 'help' || args.help) {
    printUsage();
    process.exit(0);
  }

  console.error(`ERROR: Unknown command "${cmd}".`);
  printUsage();
  process.exit(64);
}

main();
