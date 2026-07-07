/**
 * Security regression tests for rendering UNTRUSTED downstream data.
 *
 * agent-warden's threat model treats the downstream MCP server as hostile, so
 * tool names / reasons / error strings it controls must not be able to (a) emit
 * raw terminal escape sequences when the operator runs `warden log`, nor (b)
 * smuggle a spreadsheet formula through `warden export` CSV output.
 *
 * These drive the real dist/cli.js so they exercise the shipped code paths
 * (formatAuditLine / csvField), not a replica.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const CLI = path.resolve(process.cwd(), 'dist', 'cli.js');

function seedLog(entries: Array<Record<string, unknown>>): string {
  const suffix = Math.random().toString(36).slice(2);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `warden-untrusted-${suffix}-`));
  const logFile = path.join(dir, 'audit.jsonl');
  fs.writeFileSync(logFile, entries.map((e) => JSON.stringify(e)).join('\n') + '\n', 'utf8');
  return logFile;
}

function runCLI(args: string[], logFile: string) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    // NO_COLOR so picocolors adds no escapes of its own; any ESC left in
    // stdout must therefore come from an unsanitized untrusted field.
    env: { ...process.env, WARDEN_LOG: logFile, NO_COLOR: '1' },
  });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status ?? 0 };
}

const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);

describe('warden log — terminal escape neutralization', () => {
  test('strips ANSI/OSC control chars from downstream tool/reason/error', () => {
    const logFile = seedLog([
      {
        ts: '2026-01-01T00:00:00.000Z',
        tool: `evil${ESC}]0;pwned${BEL}`,
        verdict: 'allow',
        durationMs: 1,
        reason: `note${ESC}[2J`,
        error: `boom${ESC}[31m`,
      },
    ]);

    const { stdout, status } = runCLI(['log', '--no-follow'], logFile);
    expect(status).toBe(0);
    // No raw escape / bell bytes survive to the terminal.
    expect(stdout).not.toContain(ESC);
    expect(stdout).not.toContain(BEL);
    // Control chars are replaced (U+FFFD), and the surrounding text is kept.
    expect(stdout).toContain('�');
    expect(stdout).toContain('evil');
  });
});

describe('warden export — CSV formula injection neutralization', () => {
  test('prefixes formula-triggering fields with a single quote', () => {
    const logFile = seedLog([
      {
        ts: '2026-01-01T00:00:00.000Z',
        tool: '=HYPERLINK("http://evil","x")',
        verdict: 'allow',
        durationMs: 1,
        reason: '@SUM(A1)',
      },
    ]);

    const outCsv = `${logFile}.out.csv`;
    const { status } = runCLI(['export', '-o', outCsv], logFile);
    expect(status).toBe(0);

    const csv = fs.readFileSync(outCsv, 'utf8');
    // Formula triggers are defanged: value now starts with a leading apostrophe.
    expect(csv).toContain("'=HYPERLINK");
    expect(csv).toContain("'@SUM(A1)");
    // And it is NOT written as a live formula (bare =HYPERLINK at a cell start).
    expect(csv).not.toMatch(/(^|,)=HYPERLINK/m);
  });
});
