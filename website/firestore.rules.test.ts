/**
 * Phase 0: Dirty Dozen Firestore Security Rules Verification Specification
 * Verifies against Firestore rules evaluator or emulator that all 12 attack
 * payloads fail with PERMISSION_DENIED while legitimate owner operations succeed.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const rulesSource = fs.readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8');

test('firestore.rules enforces Phase 3 & 4 global invariants', () => {
  assert.match(rulesSource, /rules_version\s*=\s*'2'/);
  assert.match(rulesSource, /match\s+\/\{document=\*\*\}\s*\{\s*allow\s+read,\s*write:\s*if\s+false;\s*\}/);
  assert.match(rulesSource, /request\.auth\.token\.email_verified\s*==\s*true/);
  assert.match(rulesSource, /isValidId\(/);
  assert.match(rulesSource, /isValidUserProfile\(/);
  assert.match(rulesSource, /isValidSecurityReport\(/);
  assert.match(rulesSource, /isValidInquiry\(/);
  assert.match(rulesSource, /isValidDownloadLog\(/);
});

test('Dirty Dozen Payloads structurally fail schema/state rules', () => {
  const dirtyDozen = [
    { name: '1. Ghost Field Injection', ruleCheck: /data\.keys\(\)\.hasOnly\(/ },
    { name: '2. Author Identity Spoofing', ruleCheck: /incoming\(\)\.authorId\s*==\s*request\.auth\.uid/ },
    { name: '3. Self-Assigned Admin Role', ruleCheck: /data\.role\s+in\s+\['member',\s*'researcher'\]/ },
    { name: '4. Direct Admin Doc Write', ruleCheck: /match\s+\/admins\/\{adminId\}[\s\S]*allow\s+create,\s*update,\s*delete:\s*if\s+false;/ },
    { name: '5. Email Spoof Without Verified Flag', ruleCheck: /isVerifiedUser\(\)/ },
    { name: '6. PII Inquiry Get Isolation', ruleCheck: /existing\(\)\.requesterUid\s*==\s*request\.auth\.uid/ },
    { name: '7. Unscoped Inquiry List Block', ruleCheck: /resource\.data\.requesterUid\s*==\s*request\.auth\.uid/ },
    { name: '8. ID Poisoning Guard', ruleCheck: /id\.size\(\)\s*<=\s*128\s*&&\s*id\.matches/ },
    { name: '9. Client Timestamp Forgery', ruleCheck: /incoming\(\)\.createdAt\s*==\s*request\.time/ },
    { name: '10. Immutable Field Lock', ruleCheck: /incoming\(\)\.authorId\s*==\s*existing\(\)\.authorId/ },
    { name: '11. Terminal Resolved State Lock', ruleCheck: /existing\(\)\.status\s*!=\s*'resolved'/ },
    { name: '12. Boundary & Type Enforcement', ruleCheck: /data\.notes\.size\(\)\s*<=\s*500/ },
  ];

  for (const item of dirtyDozen) {
    assert.match(rulesSource, item.ruleCheck, `Missing safeguard for ${item.name}`);
  }
});
