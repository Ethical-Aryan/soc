import { describe, expect, it } from 'vitest';
import { ApiRequestError } from '@/api/client';
import {
  csvCell,
  formatBytes,
  formatDurationMinutes,
  formatUtcTimestamp,
  sanitizeFilename,
  truncateHash,
} from '@/utils/format';

describe('forensic formatting and sanitization utilities', () => {
  it('formats UTC timestamps safely and falls back on invalid dates', () => {
    expect(formatUtcTimestamp('2026-12-16T04:05:09Z')).toBe('2026-12-16 04:05:09 UTC');
    expect(formatUtcTimestamp('2026-12-16T04:05:09Z', false)).toBe('2026-12-16 04:05 UTC');
    expect(formatUtcTimestamp('not-a-timestamp')).toBe('not-a-timestamp');
  });

  it('formats byte counts, durations, and cryptographic hashes cleanly', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatDurationMinutes(45)).toBe('45m');
    expect(formatDurationMinutes(125)).toBe('2h 5m');
    expect(truncateHash('a'.repeat(64), 8, 6)).toBe('aaaaaaaa…aaaaaa');
  });

  it('sanitizes uploaded filenames against path traversal', () => {
    expect(sanitizeFilename('..\\..\\evil/../../auth.json')).toBe('auth.json');
    expect(sanitizeFilename('report name;rm -rf.csv')).toBe('report_name_rm_-rf.csv');
  });

  it('neutralizes CSV spreadsheet formula injection prefixes', () => {
    expect(csvCell('=cmd|calc')).toBe('"\'=cmd|calc"');
    expect(csvCell('+SUM(A1)')).toBe('"\'+SUM(A1)"');
    expect(csvCell('-1+1')).toBe('"\'-1+1"');
    expect(csvCell('@evil')).toBe('"\'@evil"');
    expect(csvCell('normal "text"')).toBe('"normal ""text"""');
  });

  it('preserves HTTP status and error code on ApiRequestError', () => {
    const err = new ApiRequestError('Unauthorized workspace access', 403, 'FORBIDDEN', 'req-123');
    expect(err.status).toBe(403);
    expect(err.message).toBe('Unauthorized workspace access');
    expect(err.code).toBe('FORBIDDEN');
    expect(err.requestId).toBe('req-123');
    expect(err.name).toBe('ApiRequestError');
  });
});
