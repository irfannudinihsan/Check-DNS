import React, { useState } from 'react';
import { Terminal, Copy, Check } from 'lucide-react';

interface PingPacket {
  connectedTo: string;
  responseTime: string;
  ttl: number;
  noOfBytes: number;
}

interface PingReportProps {
  target: string;
  resolvedIP: string;
  location?: string;
  packets: PingPacket[];
  summary: {
    sent: number;
    received: number;
    loss: string;
    time: string;
  };
  latency: {
    min: string;
    max: string;
    avg: string;
    stdDev: string;
  };
  key?: React.Key;
}

export default function PingReport({
  target,
  resolvedIP,
  location = 'ID',
  packets,
  summary,
  latency,
}: PingReportProps) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);

  // Generate standard CLI ping text format
  const generateRawText = () => {
    let raw = `PING ${target} (${resolvedIP}) 56(84) bytes of data.\n`;
    packets.forEach((p, idx) => {
      const t = p.responseTime.replace(' ms', '');
      raw += `64 bytes from ${p.connectedTo}: icmp_seq=${idx + 1} ttl=${p.ttl} time=${t} ms\n`;
    });
    raw += `\n--- ${target} ping statistics ---\n`;
    raw += `${summary.sent} packets transmitted, ${summary.received} received, ${summary.loss} packet loss, time ${summary.time}\n`;
    raw += `rtt min/avg/max/mdev = ${latency.min}/${latency.avg}/${latency.max}/${latency.stdDev} ms\n`;
    return raw;
  };

  const handleCopy = () => {
    const rawText = generateRawText();
    navigator.clipboard.writeText(rawText).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  return (
    <div className="pl-4 sm:pl-6 my-4 select-text max-w-4xl font-mono text-xs sm:text-sm">
      <div className="bg-surface-container-low border border-outline-variant/15 rounded-lg p-5 space-y-5 shadow-md">
        
        {/* Title bar with controls */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-outline-variant/10 gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <div className="text-[13px] sm:text-sm font-bold text-gray-200">
              Live Ping Probe ({location === 'Global' ? 'Global Fallback' : `${location} Node`})
            </div>
          </div>
          <div className="flex items-center gap-2 font-sans">
            <button
              onClick={() => setShowRaw(!showRaw)}
              className="text-[10px] bg-white/5 hover:bg-white/10 px-2..5 py-1.5 rounded transition-colors text-gray-400 hover:text-white cursor-pointer font-medium border border-white/5"
            >
              {showRaw ? 'Tampilkan Tabel' : 'Tampilkan Plain Text'}
            </button>
            <button
              onClick={handleCopy}
              className="text-[10px] bg-emerald-500/10 hover:bg-emerald-500/20 px-2.5 py-1.5 rounded transition-colors text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer font-medium border border-emerald-500/10"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3" />
                  <span>Disalin!</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Salin Log</span>
                </>
              )}
            </button>
          </div>
        </div>

        {showRaw ? (
          <pre className="bg-black/40 p-4 rounded-lg font-mono text-emerald-400/90 leading-relaxed overflow-x-auto text-[11px] sm:text-xs">
            {generateRawText()}
          </pre>
        ) : (
          <div className="space-y-6">
            
            {/* Header Title exactly matching dnschecker.org layout */}
            <div className="flex items-center gap-1.5 text-base sm:text-lg font-bold font-sans">
              <span className="text-gray-100">Ping Result for IP:</span>
              <span className="text-emerald-400 tracking-tight">{resolvedIP}</span>
            </div>

            {/* Main Packets Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left font-sans text-xs sm:text-[13px]">
                <thead>
                  <tr className="border-b border-white/5 text-gray-400 font-semibold">
                    <th className="pb-2.5 font-bold">Connected To</th>
                    <th className="pb-2.5 font-bold text-center sm:text-left">Response Time</th>
                    <th className="pb-2.5 font-bold text-center">TTL</th>
                    <th className="pb-2.5 font-bold text-center sm:text-right">No of Bytes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 text-gray-300">
                  {packets.map((packet, idx) => (
                    <tr key={idx} className="hover:bg-white/[0.02] transition-colors">
                      <td className="py-2.5 font-mono text-[11px] sm:text-xs">{packet.connectedTo}</td>
                      <td className="py-2.5 font-semibold text-center sm:text-left text-emerald-300">{packet.responseTime}</td>
                      <td className="py-2.5 text-center font-mono text-gray-400">{packet.ttl}</td>
                      <td className="py-2.5 text-center sm:text-right font-mono text-gray-400">{packet.noOfBytes}</td>
                    </tr>
                  ))}
                  {packets.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-4 text-center text-rose-400 font-medium">
                        Koneksi gagal atau ICMP diblokir oleh target.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Packet Summary section */}
            <div className="space-y-2.5 border-t border-white/5 pt-4">
              <h4 className="text-xs sm:text-sm font-bold text-gray-200 font-sans tracking-wide">Packet Summary</h4>
              <div className="grid grid-cols-4 gap-2 bg-white/[0.02] border border-white/5 rounded-lg p-3 text-center sm:text-left">
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Sent</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{summary.sent}</div>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Received</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{summary.received}</div>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Loss</div>
                  <div className="text-sm font-bold text-rose-400 font-mono">{summary.loss}</div>
                </div>
                <div className="space-y-1 sm:text-right">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Time</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{summary.time}</div>
                </div>
              </div>
            </div>

            {/* Latency Summary section */}
            <div className="space-y-2.5 pt-1">
              <h4 className="text-xs sm:text-sm font-bold text-gray-200 font-sans tracking-wide">Latency Summary</h4>
              <div className="grid grid-cols-4 gap-2 bg-white/[0.02] border border-white/5 rounded-lg p-3 text-center sm:text-left">
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Min</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{latency.min}</div>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Max</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{latency.max}</div>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">Avg</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{latency.avg}</div>
                </div>
                <div className="space-y-1 sm:text-right">
                  <div className="text-[10px] uppercase text-gray-500 font-bold tracking-wider">StdDev</div>
                  <div className="text-sm font-bold text-gray-200 font-mono">{latency.stdDev}</div>
                </div>
              </div>
            </div>

          </div>
        )}
      </div>
    </div>
  );
}
