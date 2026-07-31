import React, { useState } from 'react';
import NetworkSidebar from './components/NetworkSidebar';
import TerminalConsole from './components/TerminalConsole';
import { TerminalLine, RecordType } from './types';
import { resolveDNS } from './utils/dns';
import {
  createCommandLine,
  delay,
  formatDNSOutput,
  generateWhoisOutput,
  generateSSLOutput,
  fetchRealSSL,
  performHostLookup,
  simulateMTR,
  simulatePing,
  simulateTraceroute,
  simulatePortScan,
  simulateTelnet,
  simulateRepCheck,
  sanitizeURL,
} from './utils/commandSimulators';

// Pre-populated history to match the requested screenshot exactly on page load!
const INITIAL_HISTORY: TerminalLine[] = [
  // 1. mtr
  createCommandLine('mtr --report --report-cycles 10 google.com'),
  {
    id: 'init-mtr',
    type: 'system',
    text: 'MTR',
    isRichOutput: true,
    richData: {
      target: 'google.com',
      resolvedIP: '142.251.52.145',
      hops: [
        { hop: '1.|--', host: '192.168.1.1', loss: '0.0%', snt: 10, last: '0.4', avg: '0.5', best: '0.4', wrst: '1.2' },
        { hop: '2.|--', host: '10.254.0.1', loss: '0.0%', snt: 10, last: '1.2', avg: '1.4', best: '1.1', wrst: '3.8' },
        { hop: '3.|--', host: '72.14.238.221', loss: '0.0%', snt: 10, last: '8.4', avg: '8.6', best: '8.2', wrst: '12.1' },
         { hop: '4.|--', host: '142.251.52.145', loss: '10.0%', snt: 10, last: '9.1', avg: '9.2', best: '8.9', wrst: '10.4' },
      ],
    },
  },
  // 2. whois
  createCommandLine('whois google.com | grep "Expiry Date"'),
  {
    id: 'init-whois-out',
    type: 'output',
    text: 'Registry Expiry Date: 2028-09-14T04:00:00Z',
  },
  // 3. dig mx
  createCommandLine('dig +short mx google.com'),
  {
    id: 'init-dig-out-1',
    type: 'output',
    text: '10 aspmx.l.google.com.',
  },
  {
    id: 'init-dig-out-2',
    type: 'output',
    text: '20 alt1.aspmx.l.google.com.',
  },
  {
    id: 'init-dig-out-3',
    type: 'output',
    text: '30 alt2.aspmx.l.google.com.',
  },
  // 4. curl -I
  createCommandLine('curl -I https://google.com'),
  {
    id: 'init-curl-out',
    type: 'output',
    text: `HTTP/2 200 OK\ncontent-type: text/html; charset=UTF-8\ndate: Wed, 24 May 2024 14:12:01 GMT\nserver: gws\nx-xss-protection: 0\nx-frame-options: SAMEORIGIN`,
  },
];

export default function App() {
  const [history, setHistory] = useState<TerminalLine[]>(INITIAL_HISTORY);
  const [isLoading, setIsLoading] = useState(false);
  const [activePath, setActivePath] = useState('~/queries/mtr_reports');

  const handleClearTerminal = () => {
    setHistory([]);
  };

  const executeCommand = async (actionType: string, value: string) => {
    if (isLoading || !value) return;

    setIsLoading(true);

    try {
      // 1. Resolve path based on action category
      let cleanType = actionType;
      let path = activePath;

      if (actionType.startsWith('domain_')) {
        path = '~/queries/dns_lookups';
        cleanType = actionType.replace('domain_', '');
      } else if (actionType.startsWith('ip_')) {
        path = '~/queries/ip_audits';
        cleanType = actionType.replace('ip_', '');
      } else if (actionType === 'port') {
        path = '~/queries/port_probes';
      } else if (actionType === 'sanitize') {
        path = '~/queries/url_filters';
      }

      setActivePath(path);

      // Helper to append a single line
      const appendLine = (line: TerminalLine) => {
        setHistory((prev) => [...prev, line]);
      };

      // Helper to append multiple lines
      const appendLines = (lines: TerminalLine[]) => {
        setHistory((prev) => [...prev, ...lines]);
      };

      // Split the incoming value to check for multi-command batch payload
      const items = value.split('|||');

      for (let i = 0; i < items.length; i++) {
        const itemVal = items[i];

        if (items.length > 1) {
          appendLine({
            id: `progress-${Math.random()}`,
            type: 'system',
            text: `\n[BATCH ${i + 1}/${items.length}] Running target: ${itemVal}`,
          });
        }

        // 2. Perform actions and append inputs/outputs natively
        if (['a', 'ns', 'mx', 'aaaa', 'cname', 'txt'].includes(cleanType)) {
          const recordType = cleanType.toUpperCase() as RecordType;
          appendLine(createCommandLine(`dig +short ${recordType} ${itemVal}`));
          await delay(300); // UI breathing room for simulated CLI delay

          try {
            const records = await resolveDNS(itemVal, recordType);
            const formatted = formatDNSOutput(records, itemVal, recordType);
            appendLines(formatted);
          } catch (err: any) {
            appendLine({
              id: `err-${Math.random()}`,
              type: 'error',
              text: `dig: lookup failed: ${err.message || 'connection timeout'}`,
            });
          }
        } else if (cleanType === 'whois') {
          appendLine(createCommandLine(`whois ${itemVal}`));
          await delay(400);
          const data = await generateWhoisOutput(itemVal);
          appendLines(data);
        } else if (cleanType === 'ssl') {
          appendLine(createCommandLine(`openssl s_client -connect ${itemVal}:443 -showcerts`));
          await delay(500);
          const data = await fetchRealSSL(itemVal);
          appendLines(data);
        } else if (cleanType === 'hostip') {
          appendLine(createCommandLine(`host ${itemVal}`));
          await delay(500);
          const data = await performHostLookup(itemVal);
          appendLines(data);
        } else if (cleanType === 'telnet') {
          const data = await simulateTelnet(itemVal);
          appendLines(data);
        } else if (cleanType === 'mtr') {
          appendLine(createCommandLine(`mtr --report --report-cycles 10 ${itemVal}`));
          await delay(600);
          const data = await simulateMTR(itemVal);
          appendLines(data);
        } else if (cleanType === 'abusedb') {
          appendLine(createCommandLine(`abuseipdb check ${itemVal}`));
          await delay(400);
          const data = await simulateRepCheck(itemVal);
          appendLines(data);
        } else if (cleanType === 'ping') {
          appendLine(createCommandLine(`ping -c 5 ${itemVal}`));
          await delay(500);
          const data = await simulatePing(itemVal);
          appendLines(data);
        } else if (cleanType === 'traceroute') {
          appendLine(createCommandLine(`traceroute ${itemVal}`));
          await delay(600);
          const data = await simulateTraceroute(itemVal);
          appendLines(data);
        } else if (cleanType === 'port') {
          // Value format "target:port:service" - handle targets with colons safely
          const lastColonIdx = itemVal.lastIndexOf(':');
          const service = itemVal.substring(lastColonIdx + 1);
          const remaining = itemVal.substring(0, lastColonIdx);
          const secondLastColonIdx = remaining.lastIndexOf(':');
          const portStr = remaining.substring(secondLastColonIdx + 1);
          const target = remaining.substring(0, secondLastColonIdx);
          
          const portNum = parseInt(portStr);
          appendLine(createCommandLine(`nc -zvw4 ${target} ${portNum}`));
          await delay(500);
          const data = await simulatePortScan(target, portNum, service);
          appendLines(data);
        } else if (cleanType === 'sanitize') {
          const { lines } = sanitizeURL(itemVal);
          appendLines(lines);
        }

        // Add small breathing room between sequential tasks
        if (items.length > 1 && i < items.length - 1) {
          await delay(250);
        }
      }
    } catch (e: any) {
      setHistory((prev) => [
        ...prev,
        {
          id: `core-err-${Math.random()}`,
          type: 'error',
          text: `[FATAL] Terminal console exception occurred: ${e.message}`,
        },
      ]);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="antialiased text-on-background min-h-screen bg-background">
      <main className="grid grid-cols-1 lg:grid-cols-12 min-h-screen gap-0 overflow-hidden">
        {/* Left Column (Diagnostic Tools input panel) */}
        <NetworkSidebar onExecuteCommand={executeCommand} isLoading={isLoading} />

        {/* Right Column (Dynamic Interactive terminal visualization) */}
        <TerminalConsole
          history={history}
          onClear={handleClearTerminal}
          isLoading={isLoading}
          activePath={activePath}
        />
      </main>

      {/* Subtle background overlay decorative grain texture to match screenshot feel */}
      <div
        className="fixed inset-0 pointer-events-none opacity-[0.025] contrast-150 brightness-150"
        style={{
          backgroundImage:
            "url('https://lh3.googleusercontent.com/aida-public/AB6AXuC1blywzAIeYnZx1IjxwGvvv5jU4oCe4HBOligd70RhH563KLuOBLksLa5LCuPJoZbHQ1y3kWnM3zbE7lQn3uP6iaoHQZ446RH07BYZH6hSCuMo3bTnRggn6VszBBCxaMYe77bvs98BJxn0mx4jQGkXPIa_vg12uVM-2MDQhBXIRrqfWOFKdBp2hoMJWLYF7EkvfwLxRyPNY92hFw4cEtVqvhPvwIHX-I8AWNPFavFYHX1cYGKiNGnBdrCXBFLomuGVw8EQvgfUXa4')",
        }}
      ></div>
    </div>
  );
}
