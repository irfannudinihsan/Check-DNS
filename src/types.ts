export interface TerminalLine {
  id: string;
  type: 'command' | 'output' | 'info' | 'success' | 'warning' | 'error' | 'system' | 'header' | 'divider';
  text: string;
  prefix?: string;
  timestamp?: string;
  isRichOutput?: boolean;
  richData?: any; // For custom table rendering like MTR table, GeoIP cards, etc.
}

export type RecordType = 'A' | 'NS' | 'MX' | 'AAAA' | 'CNAME' | 'TXT' | 'PTR';

export interface DNSRecord {
  name: string;
  type: string;
  TTL: number;
  data: string;
}

export interface GeoIPInfo {
  ip: string;
  city?: string;
  region?: string;
  country_name?: string;
  country_code?: string;
  postal?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  asn?: string;
  org?: string;
  asn_org?: string;
  currency?: string;
}

export interface PortScanResult {
  port: number;
  service: string;
  status: 'OPEN' | 'CLOSED' | 'FILTERED';
  detail?: string;
}
