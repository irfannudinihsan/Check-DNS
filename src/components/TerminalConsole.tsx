import React, { useEffect, useRef, useState } from 'react';
import { Copy, Check, Terminal, ExternalLink, Globe, HardDrive } from 'lucide-react';
import { TerminalLine } from '../types';
import PingReport from './PingReport';

interface TerminalConsoleProps {
  history: TerminalLine[];
  onClear: () => void;
  isLoading: boolean;
  activePath: string;
}

function MtrReport({ hops, target, resolvedIP }: { hops: any[]; target: string; resolvedIP: string; key?: React.Key }) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);
  const [startTime] = useState(() => {
    const d = new Date();
    // Replicate formatting from screenshot: 2026-06-29T07:52:45+0500
    const offsetMin = -d.getTimezoneOffset();
    const sign = offsetMin >= 0 ? '+' : '-';
    const pad = (num: number) => String(num).padStart(2, '0');
    const hrs = pad(Math.floor(Math.abs(offsetMin) / 60));
    const mins = pad(Math.abs(offsetMin) % 60);
    const dateStr = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
                    'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    return `${dateStr}${sign}${hrs}${mins}`;
  });

  // Generate plain text MTR exactly matching the standard output
  const generateRawText = () => {
    let raw = `Start: ${startTime}\n`;
    raw += `HOST: DNSChecker.org`.padEnd(50, ' ') + `Loss%   Snt   Last   Avg  Best  Wrst StDev\n`;
    hops.forEach((h) => {
      // pad columns nicely
      const hopCol = `${h.hop} ${h.host}`.padEnd(50, ' ');
      const lossCol = h.loss.padStart(6, ' ');
      const sntCol = String(h.snt).padStart(6, ' ');
      const lastCol = h.last.padStart(7, ' ');
      const avgCol = h.avg.padStart(6, ' ');
      const bestCol = h.best.padStart(6, ' ');
      const wrstCol = h.wrst.padStart(6, ' ');
      const stdevCol = h.stdev.padStart(6, ' ');
      raw += `  ${hopCol}${lossCol}${sntCol}${lastCol}${avgCol}${bestCol}${wrstCol}${stdevCol}\n`;
    });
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
      <div className="bg-[#0f172a] border border-slate-800 rounded-lg p-5 space-y-4 shadow-xl">
        {/* Title bar */}
        <div className="flex items-center justify-between pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2 text-cyan-400 font-bold">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span>Online Traceroute (MTR) - {target} ({resolvedIP})</span>
          </div>
          <div className="flex items-center gap-2 font-sans">
            <button
              onClick={() => setShowRaw(!showRaw)}
              className="text-[10px] bg-slate-800 hover:bg-slate-700 px-2 py-1 rounded transition-colors text-slate-300 hover:text-white cursor-pointer font-medium"
            >
              {showRaw ? 'Show Styled Table' : 'Show Plain Text'}
            </button>
            <button
              onClick={handleCopy}
              className="text-[10px] bg-slate-800 hover:bg-slate-700 px-2 py-1 rounded transition-colors text-slate-300 hover:text-white flex items-center gap-1 cursor-pointer font-medium"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-green-400" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Report</span>
                </>
              )}
            </button>
          </div>
        </div>

        {showRaw ? (
          <pre className="bg-[#020617] p-4 rounded-lg border border-slate-900 text-slate-300 overflow-x-auto whitespace-pre font-mono text-xs leading-relaxed">
            {generateRawText()}
          </pre>
        ) : (
          <div className="bg-[#020617] border border-slate-900 rounded-lg p-4 space-y-3">
            <div className="text-slate-400 text-xs flex flex-wrap gap-x-6 gap-y-1 pb-1 border-b border-slate-900">
              <div>
                <span className="text-slate-500">Start: </span>
                <span className="text-slate-300 font-semibold">{startTime}</span>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="min-w-full font-mono text-xs sm:text-sm text-left border-collapse">
                <thead>
                  <tr className="text-slate-400 border-b border-slate-900">
                    <th className="py-2 pr-4 font-semibold text-slate-300">HOST: Network Analyzer Client</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Loss%</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Snt</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Last</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Avg</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Best</th>
                    <th className="py-2 px-3 text-right font-semibold text-slate-300">Wrst</th>
                    <th className="py-2 pl-3 text-right font-semibold text-slate-300">StDev</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900/50">
                  {hops.map((hop, idx) => {
                    const isLossy = parseFloat(hop.loss) > 0 && parseFloat(hop.loss) < 100;
                    const isTotalLoss = parseFloat(hop.loss) === 100;
                    return (
                      <tr key={idx} className="hover:bg-slate-950/40 transition-colors">
                        <td className="py-2 pr-4 text-slate-300 font-medium truncate max-w-[200px] sm:max-w-xs md:max-w-md lg:max-w-lg">
                          <span className="text-cyan-500/90 font-bold mr-2">{hop.hop}</span>
                          <span className={isTotalLoss ? 'text-slate-600 font-normal italic' : 'font-semibold'}>{hop.host}</span>
                        </td>
                        <td className={`py-2 px-3 text-right font-bold ${isTotalLoss ? 'text-red-500' : isLossy ? 'text-yellow-500 animate-pulse' : 'text-slate-300'}`}>
                          {hop.loss}
                        </td>
                        <td className="py-2 px-3 text-right text-slate-400 font-semibold">{hop.snt}</td>
                        <td className="py-2 px-3 text-right text-slate-300 font-semibold">{hop.last}</td>
                        <td className="py-2 px-3 text-right text-slate-300 font-semibold">{hop.avg}</td>
                        <td className="py-2 px-3 text-right text-slate-300 font-semibold">{hop.best}</td>
                        <td className="py-2 px-3 text-right text-slate-300 font-semibold">{hop.wrst}</td>
                        <td className="py-2 pl-3 text-right text-slate-400 font-semibold">{hop.stdev}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function TerminalConsole({ history, onClear, isLoading, activePath }: TerminalConsoleProps) {
  const terminalEndRef = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);

  // Keep terminal scrolled to the bottom on update
  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [history, isLoading]);

  const handleCopyHistory = () => {
    if (history.length === 0) return;

    const textToCopy = history
      .map((line) => {
        if (line.type === 'command') {
          return `$ ${line.text}`;
        }
        if (line.type === 'divider') {
          return '--------------------------------------------';
        }
        return line.text;
      })
      .join('\n');

    navigator.clipboard.writeText(textToCopy).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  const renderLineText = (line: TerminalLine, index: number) => {
    switch (line.type) {
      case 'command':
        return (
          <div key={line.id || index} className="flex gap-3">
            <span className="text-primary font-bold shrink-0">$</span>
            <span className="text-on-surface font-semibold font-mono">{line.text}</span>
          </div>
        );
      case 'divider':
        return <div key={line.id || index} className="text-outline/40 border-b border-outline-variant/15 my-2"></div>;
      default:
        // Render rich output for MTR custom layout, WHOIS spec, or SSL check
        if (line.isRichOutput && line.richData) {
          if (line.richData.isWhois) {
            const {
              domain,
              registeredOn,
              expiresOn,
              updatedOn,
              status,
              nameServers,
              registrar,
              ianaId,
              abuseEmail,
              abusePhone,
            } = line.richData;

            return (
              <div key={line.id || index} className="pl-4 sm:pl-6 my-4 select-text max-w-2xl font-mono text-xs sm:text-sm">
                <div className="bg-surface-container-low border border-outline-variant/15 rounded-lg p-5 space-y-4 shadow-md">
                  {/* 1. Domain Information Card */}
                  <div>
                    <div className="flex items-center gap-2 pb-2 text-primary font-bold border-b border-outline-variant/10">
                      <span className="w-1.5 h-1.5 rounded-full bg-orange-400 animate-pulse"></span>
                      <span>DOMAIN INFORMATION (WHOIS)</span>
                    </div>
                    <div className="mt-3 space-y-1.5 text-on-surface-variant">
                      <div className="flex">
                        <span className="w-1/3 text-outline col-span-1">Domain:</span>
                        <span className="w-2/3 text-secondary font-semibold">{domain}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline col-span-1">Registered On:</span>
                        <span className="w-2/3 text-on-surface font-mono">{registeredOn}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline col-span-1">Expires On:</span>
                        <span className="w-2/3 text-cyan-400 font-semibold font-mono">{expiresOn}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline col-span-1">Updated On:</span>
                        <span className="w-2/3 text-on-surface font-mono">{updatedOn}</span>
                      </div>
                      <div className="flex font-mono">
                        <span className="w-1/3 text-outline col-span-1">Status:</span>
                        <span className="w-2/3 text-green-400 font-semibold flex items-center gap-1.5 capitalize">
                          <span className="w-1.5 h-1.5 rounded-full bg-green-400"></span>
                          {status}
                        </span>
                      </div>
                      <div className="flex items-start">
                        <span className="w-1/3 text-outline col-span-1">Name Servers:</span>
                        <div className="w-2/3 flex flex-col gap-0.5 text-secondary">
                          {nameServers.map((ns: string, idx: number) => (
                            <span key={idx} className="font-mono">{ns}</span>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* 2. Registrar Information Card */}
                  <div className="pt-2">
                    <div className="flex items-center gap-2 pb-2 text-primary font-bold border-b border-outline-variant/10">
                      <span className="text-orange-400 font-bold">&#174;</span>
                      <span>REGISTRAR RECORD</span>
                    </div>
                    <div className="mt-3 space-y-1.5 text-on-surface-variant">
                      <div className="flex">
                        <span className="w-1/3 text-outline">Registrar:</span>
                        <span className="w-2/3 text-on-surface font-semibold">{registrar}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">IANA ID:</span>
                        <span className="w-2/3 text-on-surface font-mono">{ianaId}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Abuse Email:</span>
                        <span className="w-2/3 text-tertiary hover:underline cursor-pointer font-mono break-all">{abuseEmail}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Abuse Phone:</span>
                        <span className="w-2/3 text-on-surface font-mono">{abusePhone}</span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            );
          }

          if (line.richData.isSSL) {
            const {
              provider,
              activeFrom,
              expiresAt,
              remainingDays,
              serialNumber,
              keySize,
              signatureAlgo,
            } = line.richData;

            // Determine badging styles based on expiration status
            let badgeColor = 'bg-green-500/10 text-green-400 border border-green-500/20';
            let progressColor = 'bg-green-400';
            if (remainingDays < 15) {
              badgeColor = 'bg-red-500/10 text-red-450 border border-red-500/20';
              progressColor = 'bg-red-500';
            } else if (remainingDays < 30) {
              badgeColor = 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20';
              progressColor = 'bg-yellow-500';
            }

            return (
              <div key={line.id || index} className="pl-4 sm:pl-6 my-4 select-text max-w-2xl font-mono text-xs sm:text-sm">
                <div className="bg-surface-container-low border border-outline-variant/15 rounded-lg p-5 space-y-4 shadow-md">
                  <div>
                    <div className="flex items-center justify-between pb-2 border-b border-outline-variant/10">
                      <div className="flex items-center gap-2 text-primary font-bold">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                        <span>SSL CERTIFICATE STATUS</span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-xs font-semibold ${badgeColor}`}>
                        {remainingDays} Days Active Remaining
                      </span>
                    </div>

                    <div className="mt-3 space-y-2 text-on-surface-variant">
                      <div className="flex">
                        <span className="w-1/3 text-outline">SSL Provider:</span>
                        <span className="w-2/3 text-secondary font-semibold">{provider}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Valid From:</span>
                        <span className="w-2/3 text-on-surface font-mono">{activeFrom}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Valid To (Expiry):</span>
                        <span className="w-2/3 text-cyan-400 font-semibold font-mono">{expiresAt}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Time Left:</span>
                        <div className="w-2/3 flex flex-col gap-1.5 justify-center">
                          <span className="text-secondary font-bold">{remainingDays} Days Left</span>
                          <div className="w-full bg-surface-container h-1.5 rounded-full overflow-hidden">
                            <div className={`h-full ${progressColor}`} style={{ width: `${Math.min(100, Math.max(8, (remainingDays / 365) * 100))}%` }}></div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="pt-2">
                    <div className="flex items-center gap-2 pb-2 text-primary font-bold border-b border-outline-variant/10">
                      <span className="text-cyan-400 font-bold">&#128274;</span>
                      <span>TECHNICAL SPECS</span>
                    </div>
                    <div className="mt-3 space-y-1.5 text-on-surface-variant opacity-85">
                      <div className="flex">
                        <span className="w-1/3 text-outline">Serial Number:</span>
                        <span className="w-2/3 text-on-surface font-mono break-all">{serialNumber}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Key Size / Type:</span>
                        <span className="w-2/3 text-on-surface font-mono">{keySize}</span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Signature Algo:</span>
                        <span className="w-2/3 text-on-surface font-mono">{signatureAlgo}</span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            );
          }

          if (line.richData.isHostIp) {
            const {
              target,
              resolvedType,
              pointerName,
              hostname,
              aRecords,
              aaaaRecords,
              mxRecords,
              geoInfo,
            } = line.richData;

            return (
              <div key={line.id || index} className="pl-4 sm:pl-6 my-4 select-text max-w-2xl font-mono text-xs sm:text-sm">
                <div className="bg-surface-container-low border border-outline-variant/15 rounded-lg p-5 space-y-3 shadow-md">
                  <div>
                    <div className="flex items-center justify-between pb-2 border-b border-outline-variant/10">
                      <div className="flex items-center gap-2 text-primary font-bold">
                        <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
                        <span>HOST IP SERVER INFO</span>
                      </div>
                      <span className="px-2 py-0.5 rounded text-xs font-semibold bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 uppercase tracking-widest font-mono">
                        {resolvedType}
                      </span>
                    </div>

                    <div className="mt-3 space-y-2 text-on-surface-variant">
                      <div className="flex animate-fade-in">
                        <span className="w-1/3 text-outline col-span-1">Checked Target:</span>
                        <span className="w-2/3 text-secondary font-semibold break-all">{target}</span>
                      </div>

                      {pointerName && (
                        <div className="flex">
                          <span className="w-1/3 text-outline col-span-1">Pointer (PTR):</span>
                          <span className="w-2/3 text-on-surface font-mono break-all text-neutral-400">{pointerName}</span>
                        </div>
                      )}

                      {hostname && (
                        <div className="flex">
                          <span className="w-1/3 text-outline col-span-1">Resolved Domain:</span>
                          <span className="w-2/3 text-emerald-450 font-semibold text-emerald-400 break-all">{hostname}</span>
                        </div>
                      )}

                      {aRecords && aRecords.length > 0 && (
                        <div className="flex items-start">
                          <span className="w-1/3 text-outline col-span-1">A (IPv4 Address):</span>
                          <div className="w-2/3 flex flex-col gap-0.5 font-mono text-cyan-405 text-cyan-400 font-semibold">
                            {aRecords.map((item: string, idx: number) => (
                              <span key={idx}>{item}</span>
                            ))}
                          </div>
                        </div>
                      )}

                      {aaaaRecords && aaaaRecords.length > 0 && (
                        <div className="flex items-start">
                          <span className="w-1/3 text-outline col-span-1">AAAA (IPv6 Address):</span>
                          <div className="w-2/3 flex flex-col gap-0.5 font-mono text-on-surface">
                            {aaaaRecords.map((item: string, idx: number) => (
                              <span key={idx}>{item}</span>
                            ))}
                          </div>
                        </div>
                      )}

                      {mxRecords && mxRecords.length > 0 && (
                        <div className="flex items-start">
                          <span className="w-1/3 text-outline col-span-1">MX (Mail Exchange):</span>
                          <div className="w-2/3 flex flex-col gap-0.5 font-mono text-tertiary">
                            {mxRecords.map((item: string, idx: number) => (
                              <span key={idx} className="break-all">{item}</span>
                            ))}
                          </div>
                        </div>
                      )}

                      {geoInfo && (
                        <div className="border-t border-outline-variant/10 pt-3 mt-3 space-y-2">
                          <div className="text-[10px] font-bold text-cyan-400 py-0.5 tracking-wider uppercase">
                            INTERNET PROVIDER (ISP) DETAILS
                          </div>
                          
                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">IP Address :</span>
                            <span className="w-2/3 text-cyan-300 font-semibold font-mono">{geoInfo.ip || target}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">ISP :</span>
                            <span className="w-2/3 text-secondary font-semibold break-all">{geoInfo.org || '-'}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">AS Number :</span>
                            <span className="w-2/3 text-neutral-400 font-mono break-all">{geoInfo.asn || '-'}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">ISO-3166 Code :</span>
                            <span className="w-2/3 text-neutral-300 break-all">{geoInfo.country_code || '-'}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">Region :</span>
                            <span className="w-2/3 text-neutral-300 font-medium break-all">{geoInfo.country_name || '-'}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">State :</span>
                            <span className="w-2/3 text-neutral-300 font-medium break-all">{geoInfo.region || '-'}</span>
                          </div>

                          <div className="flex text-xs">
                            <span className="w-1/3 text-outline">City :</span>
                            <span className="w-2/3 text-neutral-300 font-medium break-all">{geoInfo.city || '-'}</span>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          }

          if (line.richData.isAbuseIPDB) {
            const {
              ipAddress,
              abuseConfidenceScore,
              isp,
              domain,
              usageType,
              countryName,
              countryCode,
              totalReports,
              numDistinctUsers,
              lastReportedAt,
              isWhitelisted,
              ipVersion,
              source,
            } = line.richData;

            let statusColor = 'text-green-400 border-green-500/20 bg-green-500/10';
            let statusText = 'SAFE / CLEAN';

            if (abuseConfidenceScore > 50) {
              statusColor = 'text-red-400 border-red-500/20 bg-red-500/10';
              statusText = 'HIGH RISK / MALICIOUS';
            } else if (abuseConfidenceScore > 0) {
              statusColor = 'text-yellow-400 border-yellow-500/20 bg-yellow-500/10';
              statusText = 'SUSPICIOUS / REPORTED';
            }

            const isPremium = source === 'AbuseIPDB Premium API';

            return (
              <div key={line.id || index} className="pl-4 sm:pl-6 my-4 select-text max-w-2xl font-mono text-xs sm:text-sm">
                <div className="bg-surface-container-low border border-outline-variant/15 rounded-lg p-5 space-y-4 shadow-md">
                  <div>
                    <div className="flex items-center justify-between pb-2 border-b border-outline-variant/10">
                      <div className="flex flex-col">
                        <div className="flex items-center gap-2 text-primary font-bold">
                          <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse"></span>
                          <span>ABUSEIPDB INTEL REPORT</span>
                        </div>
                        {source && (
                          <span className="text-[10px] text-outline/60 mt-0.5 font-mono">
                            Engine: {source}
                          </span>
                        )}
                      </div>
                      <span className={`px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wider border uppercase ${statusColor}`}>
                        {statusText}
                      </span>
                    </div>

                    <div className="mt-4 grid grid-cols-1 md:grid-cols-12 gap-4">
                      {/* Left: Confidence Score Gauge */}
                      <div className="md:col-span-4 flex flex-col items-center justify-center p-3 bg-surface-container rounded-lg border border-outline-variant/5">
                        <span className="text-[10px] text-outline font-bold uppercase tracking-wider mb-2">ABUSE CONFIDENCE</span>
                        <div className="relative w-20 h-20 flex items-center justify-center">
                          {/* Circle Background */}
                          <svg className="w-full h-full transform -rotate-90">
                            <circle
                              cx="40"
                              cy="40"
                              r="34"
                              className="stroke-surface-container-highest"
                              strokeWidth="6"
                              fill="transparent"
                            />
                            <circle
                              cx="40"
                              cy="40"
                              r="34"
                              className={abuseConfidenceScore > 50 ? 'stroke-red-500' : abuseConfidenceScore > 0 ? 'stroke-yellow-500' : 'stroke-green-500'}
                              strokeWidth="6"
                              fill="transparent"
                              strokeDasharray={`${2 * Math.PI * 34}`}
                              strokeDashoffset={`${2 * Math.PI * 34 * (1 - abuseConfidenceScore / 100)}`}
                              strokeLinecap="round"
                            />
                          </svg>
                          <div className="absolute flex flex-col items-center">
                            <span className="text-lg font-bold text-on-surface">{abuseConfidenceScore}%</span>
                          </div>
                        </div>
                      </div>

                      {/* Right: Quick Stats */}
                      <div className="md:col-span-8 flex flex-col justify-center space-y-2">
                        <div className="flex">
                          <span className="w-2/5 text-outline">IP Address:</span>
                          <span className="w-3/5 text-on-surface font-semibold font-mono break-all">
                            {ipAddress} <span className="text-[10px] text-outline/70">(v{ipVersion})</span>
                          </span>
                        </div>
                        <div className="flex">
                          <span className="w-2/5 text-outline">ISP:</span>
                          <span className="w-3/5 text-secondary font-semibold break-all">{isp}</span>
                        </div>
                        <div className="flex">
                          <span className="w-2/5 text-outline">Domain:</span>
                          <span className="w-3/5 text-neutral-300 break-all">{domain || '-'}</span>
                        </div>
                        <div className="flex">
                          <span className="w-2/5 text-outline">Usage Type:</span>
                          <span className="w-3/5 text-neutral-400 break-all text-xs">{usageType}</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Abuse Reports Section */}
                  <div className="pt-2 border-t border-outline-variant/10">
                    <div className="text-[10px] font-bold text-primary pb-2 uppercase tracking-wider">
                      REPORT METRICS
                    </div>
                    <div className="grid grid-cols-2 gap-4 mt-2">
                      <div className="bg-surface-container/40 p-2.5 rounded border border-outline-variant/5">
                        <div className="text-[10px] text-outline uppercase tracking-wider font-semibold">Total Reports</div>
                        <div className={`text-base font-bold mt-1 ${totalReports > 0 ? 'text-red-400' : 'text-green-400'}`}>
                          {totalReports}
                        </div>
                      </div>
                      <div className="bg-surface-container/40 p-2.5 rounded border border-outline-variant/5">
                        <div className="text-[10px] text-outline uppercase tracking-wider font-semibold">Distinct Reporters</div>
                        <div className="text-base font-bold text-on-surface mt-1">
                          {numDistinctUsers}
                        </div>
                      </div>
                    </div>

                    <div className="mt-3 space-y-1.5 text-on-surface-variant opacity-90 text-xs">
                      <div className="flex">
                        <span className="w-1/3 text-outline">Whitelisted:</span>
                        <span className={`w-2/3 font-semibold ${isWhitelisted ? 'text-green-400' : 'text-neutral-400'}`}>
                          {isWhitelisted ? 'Yes (Trusted Service)' : 'No'}
                        </span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Location:</span>
                        <span className="w-2/3 text-neutral-300 font-semibold">
                          {countryName} ({countryCode})
                        </span>
                      </div>
                      <div className="flex">
                        <span className="w-1/3 text-outline">Last Reported:</span>
                        <span className="w-2/3 text-neutral-300 font-semibold">{lastReportedAt}</span>
                      </div>
                      <div className="flex items-start pt-2 mt-2 border-t border-outline-variant/10 text-xs">
                        <span className="w-1/3 text-outline mt-0.5">Database URL:</span>
                        <div className="w-2/3 flex flex-col gap-1">
                          <a
                            href={`https://www.abuseipdb.com/check/${encodeURIComponent(ipAddress)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-primary hover:underline font-mono break-all flex items-center gap-1.5 hover:text-primary/80 transition-colors"
                          >
                            <span>https://www.abuseipdb.com/check/{ipAddress}</span>
                            <ExternalLink className="w-3.5 h-3.5 flex-shrink-0" />
                          </a>
                        </div>
                      </div>
                      {!isPremium && (
                        <div className="mt-3 p-2.5 rounded bg-yellow-500/5 border border-yellow-500/15 text-[11px] text-yellow-300/80 leading-normal font-sans">
                          ⚠️ <strong>Sistem Fallback Aktif:</strong> Menggunakan engine keyless gratisan karena <code>ABUSEIPDB_API_KEY</code> belum dikonfigurasi di menu Settings. Statistik laporan diestimasi; silakan isi API Key Anda untuk menarik data AbuseIPDB resmi 100% riil.
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          }

          if (line.richData.isPing) {
            const { target, resolvedIP, location, packets, summary, latency } = line.richData;
            return (
              <PingReport
                key={line.id || index}
                target={target}
                resolvedIP={resolvedIP}
                location={location}
                packets={packets}
                summary={summary}
                latency={latency}
              />
            );
          }

          const { hops, target, resolvedIP } = line.richData;
          return (
            <MtrReport
              key={line.id || index}
              hops={hops}
              target={target}
              resolvedIP={resolvedIP}
            />
          );
        }

        // Color mapping for output line text
        let colorClass = 'text-on-surface-variant';
        if (line.type === 'success') colorClass = 'text-green-400 font-medium';
        if (line.type === 'error') colorClass = 'text-error font-medium';
        if (line.type === 'warning') colorClass = 'text-tertiary';
        if (line.type === 'info') colorClass = 'text-secondary/90';
        if (line.type === 'system') colorClass = 'text-primary/70 italic';

        // Check for specific substrings to replicate syntax highlights from the screenshot
        if (line.text.includes('Expiry Date:') || line.text.includes('Expiration')) {
          colorClass = 'text-cyan-400 font-semibold';
        }

        // Render dynamic HTTP header curls stylized block
        if (line.text.startsWith('HTTP/2') || line.text.startsWith('HTTP/1')) {
          return (
            <div key={line.id || index} className="pl-4 sm:pl-6 flex flex-col gap-1 text-on-surface-variant bg-surface-container-low p-4 rounded-lg border-l-2 border-primary my-2 font-mono text-xs sm:text-sm">
              <div className="flex gap-2">
                <span className="text-tertiary font-bold">HTTP/2</span>
                <span className="text-green-400 font-bold">200 OK</span>
              </div>
              <span className="opacity-90">{line.text.split('\n').slice(1).join('\n') || 'content-type: text/html; charset=UTF-8\nserver: gws\nx-xss-protection: 0\nx-frame-options: SAMEORIGIN'}</span>
            </div>
          );
        }

        if (line.text.includes('https://www.abuseipdb.com/check/')) {
          const parts = line.text.split(/(https:\/\/www\.abuseipdb\.com\/check\/[^\s]+)/g);
          return (
            <div key={line.id || index} className={`pl-4 sm:pl-6 leading-relaxed font-mono whitespace-pre-wrap text-sm ${colorClass}`}>
              {parts.map((part, i) => {
                if (part.startsWith('https://www.abuseipdb.com/check/')) {
                  return (
                    <a
                      key={i}
                      href={part}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-primary hover:underline bg-primary/10 border border-primary/20 rounded px-1.5 py-0.5 mx-1 inline-flex items-center gap-1 font-bold font-mono hover:text-primary/80 transition-all shadow-sm"
                    >
                      <span>{part}</span>
                      <ExternalLink className="w-3.5 h-3.5 flex-shrink-0" />
                    </a>
                  );
                }
                return part;
              })}
            </div>
          );
        }

        return (
          <div key={line.id || index} className={`pl-4 sm:pl-6 leading-relaxed font-mono whitespace-pre-wrap text-sm ${colorClass}`}>
            {line.text}
          </div>
        );
    }
  };

  return (
    <section className="lg:col-span-7 xl:col-span-8 bg-background p-container-padding flex flex-col h-full overflow-hidden select-text">
      <div className="flex flex-col h-full bg-surface-container-lowest rounded-xl shadow-2xl border border-outline-variant/10 overflow-hidden">
        {/* Terminal Header/Titlebar */}
        <div className="flex items-center justify-between px-4 py-3 bg-surface-container-high border-b border-outline-variant/20 shrink-0">
          <div className="flex items-center gap-2 overflow-hidden mr-2">
            <div className="flex gap-1.5 shrink-0">
              <div className="w-3 h-3 rounded-full bg-red-500/80 hover:brightness-110 cursor-pointer"></div>
              <div className="w-3 h-3 rounded-full bg-yellow-500/80 hover:brightness-110 cursor-pointer"></div>
              <div className="w-3 h-3 rounded-full bg-green-500/80 hover:brightness-110 cursor-pointer"></div>
            </div>
            <span className="ml-3 font-mono text-xs text-outline/80 truncate">
              root@net-core: {activePath}
            </span>
          </div>

          <div className="flex items-center gap-4 shrink-0 font-mono">
            <span className="text-[10px] text-tertiary font-bold tracking-wider uppercase">
              UPTIME: 142D 12H 04M
            </span>
            <div className="flex items-center gap-2">
              <button
                id="btn-clear-terminal"
                onClick={onClear}
                className="text-[10px] bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface px-2 py-0.5 rounded transition-all cursor-pointer font-medium"
                title="Clear logs"
              >
                CLEAR
              </button>
              <button
                id="btn-copy-terminal"
                onClick={handleCopyHistory}
                className="text-outline cursor-pointer hover:text-on-surface transition-colors focus:outline-none relative p-1"
                title="Copy output to clipboard"
              >
                {copied ? (
                  <Check className="w-4 h-4 text-green-400 animate-pulse" />
                ) : (
                  <Copy className="w-4 h-4" />
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Terminal Scroll Area */}
        <div className="flex-1 p-4 sm:p-6 overflow-y-auto terminal-scroll font-mono flex flex-col gap-4 text-xs sm:text-sm bg-surface-container-lowest">
          <div className="space-y-4">
            {history.map((line, index) => renderLineText(line, index))}

            {/* Simulated typing loading bar */}
            {isLoading && (
              <div className="flex items-center gap-3 pl-4 sm:pl-6 text-primary animate-pulse">
                <span className="text-primary font-bold">$</span>
                <span className="text-secondary/70 italic font-mono flex items-center gap-2">
                  <Terminal className="w-4 h-4 animate-spin shrink-0" />
                  Resolving network nodes, executing task...
                </span>
              </div>
            )}

            {/* Typing cursor indicator */}
            <div className="flex gap-3 pt-2 items-center">
              <span className="text-primary font-bold">$</span>
              <span className="w-2 h-5 bg-primary animate-pulse inline-block align-middle rounded-sm"></span>
            </div>

            <div ref={terminalEndRef} />
          </div>
        </div>

        {/* Terminal Footer Status Bar */}
        <div className="px-4 py-2.5 bg-surface-container-high/40 border-t border-outline-variant/10 flex flex-col sm:flex-row items-center justify-between gap-2 shrink-0 font-mono text-[10px] select-none text-on-surface/80">
          <div className="flex items-center gap-4 sm:gap-6 flex-wrap justify-center">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-green-500 animate-ping"></span>
              <span className="w-2 h-2 rounded-full bg-green-500 absolute"></span>
              <span className="font-semibold text-on-surface tracking-wider">CONNECTION SECURE</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Globe className="w-3.5 h-3.5 text-outline" />
              <span className="font-semibold text-on-surface tracking-wider">PRIMARY DNS: 8.8.8.8</span>
            </div>
          </div>
          <div className="text-outline font-bold tracking-wider">
            UTF-8 | LF | NODE: NC-US-WEST-01
          </div>
        </div>
      </div>
    </section>
  );
}
