import assert from 'node:assert/strict';
import test from 'node:test';

import { maskPersonalInfo } from '../anonymize.ts';

test('masks Indian and international phone numbers while preserving 1930 and am=15000', () => {
  const input =
    'Call +91 98765 43210 or 9876543210 or +1 (555) 234-5678. Pay am=15000 or call helpline 1930.';
  const output = maskPersonalInfo(input);

  assert.equal(
    output,
    'Call [REDACTED_PHONE] or [REDACTED_PHONE] or [REDACTED_PHONE]. Pay am=15000 or call helpline 1930.'
  );
  assert.ok(output.includes('1930'));
  assert.ok(output.includes('am=15000'));
});

test('masks UPI pa= parameters and standalone VPAs while keeping UPI context', () => {
  const upiUri =
    'upi://pay?pa=9876543210@okicici&pn=SBI%20KYC&am=15000&tn=Urgent or send to fraud@ybl';
  const output = maskPersonalInfo(upiUri);

  assert.equal(
    output,
    'upi://pay?pa=[REDACTED_UPI]&pn=SBI%20KYC&am=15000&tn=Urgent or send to [REDACTED_UPI]'
  );
  assert.ok(output.includes('am=15000'));
  assert.ok(output.includes('SBI%20KYC'));
  assert.ok(output.includes('Urgent'));
});

test('masks emails without breaking standalone UPI masking', () => {
  const output = maskPersonalInfo('Mail rahul.sharma@gmail.com or pay ramesh9821@okaxis');
  assert.equal(output, 'Mail [REDACTED_EMAIL] or pay [REDACTED_UPI]');
});

test('masks PAN, grouped/ungrouped Aadhaar, and 11-16 digit bank/card numbers', () => {
  const panOut = maskPersonalInfo('Update PAN ABCDE1234F immediately to avoid block');
  assert.equal(panOut, 'Update PAN [REDACTED_PAN] immediately to avoid block');

  const aadhaarGrouped = maskPersonalInfo('Verify Aadhaar 2345 6789 0123 and 2345-6789-0123');
  assert.equal(aadhaarGrouped, 'Verify Aadhaar [REDACTED_AADHAAR] and [REDACTED_AADHAAR]');

  const aadhaarUngrouped = maskPersonalInfo('Your Aadhaar 234567890123 is suspended');
  assert.equal(aadhaarUngrouped, 'Your Aadhaar [REDACTED_AADHAAR] is suspended');

  const accountOut = maskPersonalInfo(
    'Transfer to A/C 12345678901234 or card 4111 2222 3333 4444 or acct 123456789012'
  );
  assert.equal(
    accountOut,
    'Transfer to A/C [REDACTED_ACCOUNT] or card [REDACTED_ACCOUNT] or acct [REDACTED_ACCOUNT]'
  );
});

test('preserves timestamps, URL path IDs, and scam keywords', () => {
  const input =
    'Urgent KYC blocked at https://drive.google.com/file/123456789012345 ts=1735300000000';
  const output = maskPersonalInfo(input);
  assert.equal(output, input);
});
