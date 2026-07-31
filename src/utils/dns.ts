import { DNSRecord, RecordType } from '../types';

/**
 * Resolves DNS records using the Google Public DNS DoH (DNS-over-HTTPS) JSON API.
 * This is 100% client-compatible, bypasses CORS, and fetches real live DNS data!
 */
export async function resolveDNS(domain: string, type: RecordType): Promise<DNSRecord[]> {
  try {
    // Sanitize domain name input
    let sanitizedDomain = domain.trim();
    if (sanitizedDomain.startsWith('http://')) {
      sanitizedDomain = sanitizedDomain.substring(7);
    } else if (sanitizedDomain.startsWith('https://')) {
      sanitizedDomain = sanitizedDomain.substring(8);
    }
    // Remove port or path if any
    sanitizedDomain = sanitizedDomain.split('/')[0].split(':')[0];

    if (!sanitizedDomain) {
      throw new Error('Invalid host or domain name specified.');
    }

    const url = `https://dns.google/resolve?name=${encodeURIComponent(sanitizedDomain)}&type=${type}`;
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`DNS lookup failed with HTTP ${response.status}`);
    }

    const json = await response.json();
    if (json.Status !== 0) {
      if (json.Status === 1) {
        throw new Error('FORMERR: Format Error - The name server was unable to interpret the query.');
      }
      if (json.Status === 2) {
        throw new Error('SERVFAIL: Server Failure - The name server was unable to process this query due to a problem with the domain\'s nameservers or DNSSEC configuration.');
      }
      if (json.Status === 3) {
        throw new Error('NXDOMAIN: Non-Existent Domain - The domain name referenced does not exist.');
      }
      if (json.Status === 4) {
        throw new Error('NOTIMP: Not Implemented - The name server does not support the requested query type.');
      }
      if (json.Status === 5) {
        throw new Error('REFUSED: Query Refused - The name server refuses to perform the specified operation.');
      }
      throw new Error(`DNS resolution returned status code ${json.Status}`);
    }

    if (!json.Answer || json.Answer.length === 0) {
      return [];
    }

    return json.Answer.map((ans: any) => {
      // Map numerical types if needed, google often returns actual number
      let typeStr = type;
      if (ans.type === 1) typeStr = 'A';
      if (ans.type === 2) typeStr = 'NS';
      if (ans.type === 15) typeStr = 'MX';
      if (ans.type === 28) typeStr = 'AAAA';
      if (ans.type === 5) typeStr = 'CNAME';
      if (ans.type === 16) typeStr = 'TXT';
      if (ans.type === 12) typeStr = 'PTR';

      return {
        name: ans.name,
        type: typeStr,
        TTL: ans.TTL,
        data: ans.data,
      };
    });
  } catch (err: any) {
    console.warn('resolveDNS error:', err.message);
    throw err;
  }
}
