/**
 * Computes a real SHA-256 hex digest using the browser Web Crypto API.
 * Used in client-side simulation mode to fingerprint uploaded evidence files
 * and exported forensic report snapshots.
 */
export async function computeSha256Hex(input: Blob | string): Promise<string> {
  const buffer =
    typeof input === 'string'
      ? new TextEncoder().encode(input)
      : await input.arrayBuffer();

  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
