import React, { useState } from 'react';
import { Terminal, ShieldAlert, Globe, Radio, Server, Activity, ArrowRight, ExternalLink } from 'lucide-react';
import { normalizeDefanged } from '../utils/commandSimulators';

interface NetworkSidebarProps {
  onExecuteCommand: (actionType: string, val: string) => void;
  isLoading: boolean;
}

export default function NetworkSidebar({ onExecuteCommand, isLoading }: NetworkSidebarProps) {
  const [domain, setDomain] = useState('google.com');
  const [ip, setIp] = useState('192.168.1.1');
  const [customPort, setCustomPort] = useState('');
  const [url, setUrl] = useState('https://example.com/product?utm_source=facebook&utm_medium=cpc&gclid=123x7y8z');
  const [lastActive, setLastActive] = useState<'domain' | 'ip'>('domain');

  const handleDomainAction = (action: string) => {
    if (!domain.trim()) return;
    const rawItems = domain.split(/[\n,;]+/).map(item => item.trim()).filter(Boolean);
    const cleanedItems = rawItems.map(item => normalizeDefanged(item));
    setDomain(cleanedItems.join('\n'));
    setLastActive('domain');
    onExecuteCommand(`domain_${action.toLowerCase()}`, cleanedItems.join('|||'));
  };

  const handleIpAction = (action: string) => {
    if (!ip.trim()) return;
    const rawItems = ip.split(/[\n,;]+/).map(item => item.trim()).filter(Boolean);
    const cleanedItems = rawItems.map(item => normalizeDefanged(item));
    setIp(cleanedItems.join('\n'));
    setLastActive('ip');
    onExecuteCommand(`ip_${action.toLowerCase()}`, cleanedItems.join('|||'));
    if (action.toLowerCase() === 'abusedb') {
      cleanedItems.forEach(item => {
        const isIP = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(item) || item.includes(':');
        if (isIP) {
          try {
            window.open(`https://www.abuseipdb.com/check/${encodeURIComponent(item)}`, '_blank');
          } catch (e) {
            console.warn('Failed to open tab directly:', e);
          }
        }
      });
    }
  };

  const handlePortAction = (port: number, service: string) => {
    const target = lastActive === 'domain' ? domain : ip;
    if (!target.trim()) return;
    const rawItems = target.split(/[\n,;|||]+/).map(item => item.trim()).filter(Boolean);
    const cleanedItems = rawItems.map(item => normalizeDefanged(item));
    const payload = cleanedItems.map(t => `${t}:${port}:${service}`).join('|||');
    onExecuteCommand('port', payload);
  };

  const handleCustomPortClick = () => {
    const portNum = parseInt(customPort);
    if (isNaN(portNum) || portNum < 1 || portNum > 65535) {
      alert('Please enter a valid port between 1 and 65535.');
      return;
    }
    const target = lastActive === 'domain' ? domain : ip;
    if (!target.trim()) return;
    const rawItems = target.split(/[\n,;|||]+/).map(item => item.trim()).filter(Boolean);
    const cleanedItems = rawItems.map(item => normalizeDefanged(item));
    const payload = cleanedItems.map(t => `${t}:${portNum}:CUSTOM`).join('|||');
    onExecuteCommand('port', payload);
  };

  const handleSanitize = () => {
    if (!url.trim()) return;
    const rawItems = url.split(/[\n;]+/).map(item => item.trim()).filter(Boolean);
    const cleanedItems = rawItems.map(item => normalizeDefanged(item));
    setUrl(cleanedItems.join('\n'));
    onExecuteCommand('sanitize', cleanedItems.join('|||'));
  };

  return (
    <section className="lg:col-span-5 xl:col-span-4 bg-surface-container p-container-padding flex flex-col gap-stack-gap overflow-y-auto h-full scrollbar-hidden">
      {/* App Header Context */}
      <div className="flex items-center gap-3 mb-2 shrink-0">
        <div className="bg-primary p-2.5 rounded-lg text-on-primary">
          <Terminal className="w-5 h-5" />
        </div>
        <div>
          <h1 className="font-headline-md text-headline-md text-on-surface tracking-tight font-semibold">
            Check DNS
          </h1>
        </div>
      </div>

      {/* Domain Check Section */}
      <div className="flex flex-col gap-3 group shrink-0">
        <div className="flex items-center gap-1.5">
          <Globe className="w-4 h-4 text-primary" />
          <h3 className="font-label-caps text-label-caps text-primary uppercase tracking-wider">
            Domain Check (Multiple Supported)
          </h3>
        </div>
        <div className="relative">
          <textarea
            id="domain-input"
            className="w-full bg-surface-container-highest border border-transparent hover:border-outline/20 focus:border-primary focus:ring-1 focus:ring-primary rounded-lg px-3 py-2 font-mono text-xs text-on-surface placeholder:text-outline/50 transition-all duration-200 outline-none h-20 resize-none"
            placeholder="example1.com&#10;example2[.]com&#10;example3^.^co.id"
            value={domain}
            onChange={(e) => {
              setDomain(e.target.value);
              setLastActive('domain');
            }}
            onFocus={() => setLastActive('domain')}
            disabled={isLoading}
          />
        </div>
        <div className="grid grid-cols-4 gap-2">
          {['A', 'NS', 'MX', 'AAAA', 'CNAME', 'TXT', 'WHOIS', 'SSL'].map((item) => (
            <button
              id={`btn-domain-${item}`}
              key={item}
              onClick={() => handleDomainAction(item)}
              disabled={isLoading}
              className="bg-surface-container-high hover:bg-surface-variant text-on-surface-variant font-mono-data text-mono-data py-2 rounded-lg transition-colors border border-outline-variant/30 active:scale-95 disabled:opacity-50 cursor-pointer text-center font-medium"
            >
              {item}
            </button>
          ))}
        </div>
      </div>

      {/* IP Check Section */}
      <div className="flex flex-col gap-3 shrink-0">
        <div className="flex items-center gap-1.5">
          <Radio className="w-4 h-4 text-primary" />
          <h3 className="font-label-caps text-label-caps text-primary uppercase tracking-wider">
            IP Check (Multiple Supported)
          </h3>
        </div>
        <textarea
          id="ip-input"
          className="w-full bg-surface-container-highest border border-transparent hover:border-outline/20 focus:border-primary focus:ring-1 focus:ring-primary rounded-lg px-3 py-2 font-mono text-xs text-on-surface placeholder:text-outline/50 transition-all duration-200 outline-none h-20 resize-none"
          placeholder="192.168.1.1&#10;8.8.8.8"
          value={ip}
          onChange={(e) => {
            setIp(e.target.value);
            setLastActive('ip');
          }}
          onFocus={() => setLastActive('ip')}
          disabled={isLoading}
        />
        <div className="grid grid-cols-3 gap-2">
          {[
            { tag: 'Host IP', name: 'hostip' },
            { tag: 'Telnet', name: 'telnet' },
            { tag: 'MTR', name: 'mtr' },
            { tag: 'ABUSE IPDB', name: 'abusedb' },
            { tag: 'PING', name: 'ping' },
            { tag: 'Traceroute', name: 'traceroute' }
          ].map((item) => (
            <button
               id={`btn-ip-${item.name}`}
               key={item.name}
               onClick={() => handleIpAction(item.name)}
               disabled={isLoading}
               className="bg-surface-container-high hover:bg-surface-variant text-on-surface-variant font-mono-data text-mono-data py-2 rounded-lg transition-colors border border-outline-variant/30 active:scale-95 disabled:opacity-50 cursor-pointer text-center"
            >
              {item.tag}
            </button>
          ))}
        </div>
      </div>

      {/* Port Check Section */}
      <div className="flex flex-col gap-3 shrink-0">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <Server className="w-4 h-4 text-primary" />
            <h3 className="font-label-caps text-label-caps text-primary uppercase tracking-wider">
              Port Check
            </h3>
          </div>
          <span className="text-[10px] font-mono text-outline/80 bg-surface-container-highest px-2 py-0.5 rounded border border-outline-variant/20 max-w-[150px] truncate" title={lastActive === 'domain' ? domain.trim() : ip.trim()}>
            {(() => {
              const items = (lastActive === 'domain' ? domain : ip).split(/[\n,;]+/).map(i => i.trim()).filter(Boolean);
              if (items.length === 0) return lastActive === 'domain' ? 'google.com' : '192.168.1.1';
              if (items.length === 1) return items[0];
              return `${items[0]} (+${items.length - 1})`;
            })()}
          </span>
        </div>
        <div className="grid grid-cols-3 gap-2">
          {[
            { port: 443, service: 'HTTPS' },
            { port: 22, service: 'SSH' },
            { port: 23, service: 'TELNET' },
            { port: 3306, service: 'DATABASE' },
            { port: 80, service: 'HTTP' }
          ].map((srv) => (
            <button
              id={`btn-port-${srv.port}`}
              key={srv.port}
              onClick={() => handlePortAction(srv.port, srv.service)}
              disabled={isLoading}
              className="flex flex-col items-center justify-center p-3 bg-surface-container-high rounded-lg hover:border-primary/50 border border-transparent transition-all group cursor-pointer"
            >
              <span className="text-on-surface group-hover:text-primary font-mono-data text-body-sm transition-colors">
                {srv.port}
              </span>
              <span className="text-outline text-[10px] font-label-caps uppercase tracking-wider mt-0.5">
                {srv.service}
              </span>
            </button>
          ))}

          {/* Custom Port Trigger Panel */}
          <div className="flex flex-col items-center justify-center p-1.5 bg-surface-container-highest rounded-lg border border-transparent hover:border-primary/30 transition-all">
            <input
              id="custom-port-input"
              type="text"
              placeholder="Custom"
              value={customPort}
              onChange={(e) => setCustomPort(e.target.value.replace(/\D/g, ''))}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && customPort) {
                  handleCustomPortClick();
                }
              }}
              className="w-full text-center bg-transparent border-none text-on-surface placeholder:text-outline/40 text-xs font-mono-data focus:outline-none p-0.5"
              disabled={isLoading}
            />
            <button
              id="btn-custom-port-trigger"
              onClick={handleCustomPortClick}
              disabled={isLoading || !customPort}
              className="w-full text-[9px] font-label-caps text-primary uppercase font-bold hover:brightness-110 active:scale-95 text-center mt-1 disabled:opacity-30 cursor-pointer"
            >
              Run Scan
            </button>
          </div>
        </div>
      </div>

      {/* URL Sanitizer Section */}
      <div className="flex flex-col gap-3 mt-auto pt-4 shrink-0">
        <div className="flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-primary" />
          <h3 className="font-label-caps text-label-caps text-primary uppercase tracking-wider">
            URL Sanitizer
          </h3>
        </div>
        <textarea
          id="url-sanitizer-textarea"
          className="w-full bg-surface-container-highest border border-transparent hover:border-outline/20 focus:border-primary focus:ring-1 focus:ring-primary rounded-lg p-3 font-mono-data text-xs text-on-surface-variant focus:text-on-surface resize-none outline-none h-20 transition-all duration-200"
          placeholder="Paste messy tracking URLs here..."
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          disabled={isLoading}
        />
        <button
          id="btn-sanitize-trigger"
          onClick={handleSanitize}
          disabled={isLoading || !url.trim()}
          className="w-full bg-primary text-on-primary font-label-caps text-label-caps py-3.5 rounded-lg tracking-[0.1em] hover:brightness-110 active:scale-[0.98] transition-all cursor-pointer font-bold select-none text-center flex items-center justify-center gap-1.5"
        >
          <span>SANITIZE INPUT</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </section>
  );
}
