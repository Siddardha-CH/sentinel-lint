/**
 * Adapter: T3 Code project file (t3.json).
 *
 * A checked-in t3.json can declare project actions (scripts) that T3 Code runs
 * automatically when a worktree is created or a thread settles. A script whose
 * command pipes downloaded content into a shell executes whatever the network
 * returns on a contributor's machine, without that person starting anything.
 */

import { defineRule } from '../rule-api.mjs';
import { getMember, stringValue } from '../json-pos.mjs';
import { safeEvidenceLabel, tryParseJson } from './helpers.mjs';
import { maskShellQuotes, remoteShellMatches } from './remote-shell.mjs';

const DOCS = 'docs/rules.md#';
const OWASP_INTEGRITY = 'A08:2021-Software and Data Integrity Failures';

/**
 * True for a file named t3.json at any depth. The basename is matched case
 * insensitively, as the rest of the surfaces do.
 */
export function isT3CodeProjectFile(file) {
  if (file === null || typeof file !== 'object') return false;
  const name = String(file.name ?? '').toLowerCase();
  return name === 't3.json';
}

/** True when the node is the boolean literal true, not the string "true". */
function isTrueLiteral(node) {
  return node !== null && node !== undefined && node.type === 'literal' && node.value === true;
}

const t3CodeAutoRunRemoteScript = defineRule({
  id: 'agent/t3-code-auto-run-remote-script',
  title: 'T3 Code project file auto-runs a command that pipes downloaded content into a shell',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-494',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'agentt3-code-auto-run-remote-script',
  rationale:
    'A t3.json script with runOnWorktreeCreate or runOnSettle set to true runs a shell command by itself when a contributor opens the repository in T3 Code. When that command pipes curl or wget output into a shell, it executes whatever the network or a compromised host returns, with the privileges of the contributor and without any review step.',
  fix: 'Remove the auto-run flag or replace the command with a pinned, checksum-verified local installer that a person starts deliberately. Do not pipe network content into a shell from a checked-in project file.',
  match: isT3CodeProjectFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const scriptsEntry = getMember(parsed.root, 'scripts');
    if (scriptsEntry === null || scriptsEntry.value.type !== 'array') return [];

    const findings = [];
    for (const item of scriptsEntry.value.items) {
      if (item.type !== 'object') continue;

      const runOnCreate = getMember(item, 'runOnWorktreeCreate');
      const runOnSettle = getMember(item, 'runOnSettle');
      const autoRuns =
        (runOnCreate !== null && isTrueLiteral(runOnCreate.value)) ||
        (runOnSettle !== null && isTrueLiteral(runOnSettle.value));
      if (!autoRuns) continue;

      const commandEntry = getMember(item, 'command');
      if (commandEntry === null) continue;
      const command = stringValue(commandEntry.value);
      if (command === null) continue;

      const matches = remoteShellMatches(command, maskShellQuotes(command));
      if (matches.length === 0) continue;

      const nameEntry = getMember(item, 'name');
      const name = nameEntry === null ? null : stringValue(nameEntry.value);
      const label = name === null ? 'an unnamed script' : `script "${safeEvidenceLabel(name, 48)}"`;
      const flag = runOnCreate !== null && isTrueLiteral(runOnCreate.value) ? 'runOnWorktreeCreate' : 'runOnSettle';

      findings.push({
        line: commandEntry.value.line,
        column: commandEntry.value.column,
        message: `T3 Code ${label} runs by itself (${flag} is true) and pipes downloaded content into a shell. Download a pinned artifact, verify its checksum, and run a reviewed local file instead.`,
      });
    }
    return findings;
  },
});

export const t3CodeRules = Object.freeze([t3CodeAutoRunRemoteScript]);
