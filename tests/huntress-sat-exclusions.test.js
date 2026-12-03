import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const rules = JSON.parse(readFileSync(new URL('../rules/detection-rules.json', import.meta.url), 'utf8'));
const source = readFileSync(new URL('../scripts/content.js', import.meta.url), 'utf8');

// Execute the real exclusion path without starting the browser content script.
// Its functions end at the same two-space indentation as their declarations.
const functions = [
  'getCachedRegex',
  'checkDomainExclusionByOrigin',
  'checkDomainExclusion',
  'checkUserUrlAllowlist',
  'urlPatternToRegex'
].map((name) => {
  const match = source.match(new RegExp(`^  function ${name}\\([^]*?^  \\}`, 'm'));
  assert.ok(match, `Content script must define ${name}`);
  return match[0];
});

const isExcluded = runInNewContext(`${functions.join('\n')}\ncheckDomainExclusion;`, {
  URL,
  detectionRules: rules,
  regexCache: new Map(),
  window: { checkUserConfig: { urlAllowlist: [] } },
  logger: { log() {}, warn() {} }
});

// Huntress's official SAT list; keep expectations independent of rule patterns.
const hosts = [
  'securitynotifications.org',
  'security-updater.com',
  'amazonsecurity.org',
  'breach-notice.com',
  'filesharingnow.com',
  'mailbox-quota.com',
  'passwordsnotification.com',
  'securelinkedin.com',
  'fraud-assistance.com',
  'payment-process.com',
  'news-article.com',
  'invite-meeting.com',
  'feedback-collect.com',
  'businessnotice.org',
  'databoxonline.com',
  'electronic-hr.com',
  'emailtransaction.com',
  'employee-services.org',
  'governmentnotice.org',
  'notificationservices.org'
];

test('all 20 Huntress SAT HTTPS hosts are excluded through the content script', () => {
  for (const host of hosts) {
    for (const url of [
      `https://${host}`,
      `https://${host}/training/sign-in?campaign=123#lesson`,
      `https://${host}?redirect=https://example.com/`,
      `HTTPS://${host.toUpperCase()}/Training?CAMPAIGN=123`,
      `https://${host}:443/lesson`
    ]) {
      assert.equal(isExcluded(url), true, url);
    }
  }
});

test('SAT exclusions do not cover other origins or URL spoofing', () => {
  for (const host of hosts) {
    for (const url of [
      `http://${host}/training`,
      `https://${host}:8443/training`,
      `https://www.${host}/training`,
      `https://login.${host}/training`,
      `https://${host}.evil.example/training`,
      `https://evil-${host}/training`,
      `https://${host.replace('.', 'x')}/training`,
      `https://${host}@evil.example/training`,
      `https://${host}:password@evil.example/training`,
      `https://evil.example/${host}`,
      `https://evil.example/?redirect=https://${host}`
    ]) {
      assert.equal(isExcluded(url), false, url);
    }
  }
  for (const url of ['https://evil.example/login', 'https://microsfot.com/login', 'invalid-url']) {
    assert.equal(isExcluded(url), false, url);
  }
});

test('existing rule exclusions still apply', () => {
  for (const url of ['https://github.com/project', 'https://tenant.cipp.app/login', 'https://zoom.us/meeting']) {
    assert.equal(isExcluded(url), true, url);
  }
});
