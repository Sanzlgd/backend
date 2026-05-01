import React from 'react';
import { motion } from 'framer-motion';
import {
  ShieldAlert, ShieldCheck, Server, Key, AlertTriangle,
  Info, ArrowRight, Wifi, Lock
} from 'lucide-react';

// ── Risk badge ───────────────────────────────────────────────────────────────
const RISK_COLORS = {
  Low:      'text-emerald-400 bg-emerald-400/10 border-emerald-400/30',
  Medium:   'text-yellow-400  bg-yellow-400/10  border-yellow-400/30',
  High:     'text-orange-400  bg-orange-400/10  border-orange-400/30',
  Critical: 'text-red-400     bg-red-400/10     border-red-400/30',
  Unknown:  'text-gray-400    bg-gray-400/10    border-gray-400/30',
};

const RiskBadge = ({ level }) => (
  <span className={`text-xs font-bold font-mono px-2 py-0.5 rounded border ${RISK_COLORS[level] ?? RISK_COLORS.Unknown}`}>
    {level ?? 'Unknown'}
  </span>
);

// ── Animation preset ─────────────────────────────────────────────────────────
const card = {
  hidden:  { opacity: 0, y: 24 },
  visible: { opacity: 1, y: 0 },
};

// ─────────────────────────────────────────────────────────────────────────────
const ResultCards = ({ results }) => {
  if (!results) return null;

  const { headers: headerData, ports: portData, xss_check: xssData, risk_level } = results;

  // v2.0 — structured format
  const checks   = headerData?.checks  ?? {};   // {header: {present, value, via_preload, via_csp}}
  const meta     = headerData?.meta    ?? {};
  const missing  = headerData?.missing ?? [];

  // ── Flatten port map (support both old and new format) ──────────────────
  const portsMap = portData?.ports ?? portData ?? {};

  return (
    <div className="w-full max-w-6xl mt-12 space-y-6">

      {/* ── Overall risk banner ──────────────────────────────────────────── */}
      <motion.div
        variants={card} initial="hidden" animate="visible" transition={{ delay: 0.05 }}
        className="glass-panel p-4 brutal-border flex flex-wrap items-center justify-between gap-4"
      >
        <div className="flex items-center gap-3">
          <Lock className="text-accent w-5 h-5" />
          <span className="font-bold font-mono text-sm">Overall Risk Score</span>
          {meta.redirected && (
            <span className="flex items-center gap-1 text-xs text-gray-400 font-mono">
              <ArrowRight className="w-3 h-3" />
              Redirected → <span className="text-white truncate max-w-[220px]">{meta.final_url}</span>
            </span>
          )}
        </div>
        <RiskBadge level={risk_level} />
      </motion.div>

      {/* ── Three-column grid ─────────────────────────────────────────────── */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">

        {/* ── Security Headers card ─────────────────────────────────────── */}
        <motion.div
          variants={card} initial="hidden" animate="visible" transition={{ delay: 0.1 }}
          className="glass-panel p-6 brutal-border"
        >
          <div className="flex items-center gap-3 mb-4 border-b border-white/10 pb-4">
            <Key className="text-accent w-6 h-6" />
            <h3 className="text-xl font-bold font-mono">Security Headers</h3>
          </div>

          {headerData?.error ? (
            <p className="text-red-400 text-sm font-mono">{headerData.error}</p>
          ) : (
            <div className="space-y-3">
              {Object.entries(checks).map(([header, info]) => {
                const present   = info?.present ?? false;
                const preload   = info?.via_preload;
                const viaCsp    = info?.via_csp;

                return (
                  <div key={header} className="flex justify-between items-start text-sm font-mono gap-2">
                    <span className="text-muted truncate max-w-[155px]" title={header}>{header}</span>
                    {present ? (
                      <span className="flex flex-col items-end gap-0.5">
                        <span className="flex items-center gap-1 text-emerald-400">
                          <ShieldCheck className="w-3.5 h-3.5" /> OK
                        </span>
                        {preload && (
                          <span className="text-[10px] text-blue-400">via preload list</span>
                        )}
                        {viaCsp && (
                          <span className="text-[10px] text-blue-400">via CSP</span>
                        )}
                      </span>
                    ) : (
                      <span className="flex items-center gap-1 text-red-400">
                        <ShieldAlert className="w-3.5 h-3.5" /> MISSING
                      </span>
                    )}
                  </div>
                );
              })}

              {/* HSTS preload note */}
              {meta.hsts_via_preload && (
                <div className="mt-3 flex items-start gap-2 text-xs text-blue-300 bg-blue-400/5 border border-blue-400/20 rounded p-2">
                  <Info className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                  <span>HSTS enforced via Chrome preload list — no header required.</span>
                </div>
              )}
            </div>
          )}
        </motion.div>

        {/* ── Open Ports card ───────────────────────────────────────────── */}
        <motion.div
          variants={card} initial="hidden" animate="visible" transition={{ delay: 0.2 }}
          className="glass-panel p-6 brutal-border"
        >
          <div className="flex items-center gap-3 mb-4 border-b border-white/10 pb-4">
            <Server className="text-accent w-6 h-6" />
            <h3 className="text-xl font-bold font-mono">Open Ports</h3>
          </div>

          {portData?.error ? (
            <p className="text-red-400 text-sm font-mono">{portData.error}</p>
          ) : (
            <div className="space-y-2">
              {Object.entries(portsMap).map(([port, info]) => {
                // Support both old string format and new object format
                const isObj  = typeof info === 'object' && info !== null;
                const state  = isObj ? info.state   : info;
                const svc    = isObj ? info.service : null;
                const risky  = isObj ? info.risky   : false;
                const isOpen = state === 'Open';

                return (
                  <div key={port} className="flex justify-between items-center text-sm font-mono">
                    <span className="text-muted">
                      :{port}{svc ? <span className="text-gray-500 text-xs"> {svc}</span> : null}
                    </span>
                    {isOpen ? (
                      <span className={`font-bold ${risky ? 'text-red-400' : 'text-amber-400'}`}>
                        {risky ? '⚠ OPEN' : 'OPEN'}
                      </span>
                    ) : (
                      <span className="text-emerald-400">CLOSED</span>
                    )}
                  </div>
                );
              })}

              {portData?.risky_open?.length > 0 && (
                <div className="mt-3 flex items-start gap-2 text-xs text-red-300 bg-red-400/5 border border-red-400/20 rounded p-2">
                  <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                  <span>
                    {portData.risky_open.map(p => `${p.service} (:${p.port})`).join(', ')} should
                    not be publicly accessible.
                  </span>
                </div>
              )}
            </div>
          )}
        </motion.div>

        {/* ── XSS card ──────────────────────────────────────────────────── */}
        <motion.div
          variants={card} initial="hidden" animate="visible" transition={{ delay: 0.3 }}
          className="glass-panel p-6 brutal-border"
        >
          <div className="flex items-center gap-3 mb-4 border-b border-white/10 pb-4">
            <AlertTriangle className="text-accent w-6 h-6" />
            <h3 className="text-xl font-bold font-mono">XSS Analysis</h3>
          </div>

          {xssData?.error ? (
            <p className="text-red-400 text-sm font-mono">{xssData.error}</p>
          ) : (
            <div className="space-y-4">
              <div className="flex justify-between items-center text-sm font-mono">
                <span className="text-muted">Forms Analyzed</span>
                <span className="text-white font-bold">{xssData?.forms_found ?? 0}</span>
              </div>

              {/* Trusted domain note */}
              {xssData?.note && (
                <div className="flex items-start gap-2 text-xs text-blue-300 bg-blue-400/5 border border-blue-400/20 rounded p-2">
                  <Info className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                  <span>{xssData.note}</span>
                </div>
              )}

              {xssData?.vulnerabilities?.length > 0 ? (
                <div>
                  <p className="text-red-400 font-bold text-sm mb-2 flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5" /> Potential Findings
                  </p>
                  <div className="space-y-2">
                    {xssData.vulnerabilities.map((v, i) => (
                      <div key={i} className="bg-black/40 p-3 rounded-lg border border-red-500/30 text-xs font-mono text-red-200">
                        <p className="font-bold mb-1">{v.type}</p>
                        <p className="text-gray-300">{v.description}</p>
                        {v.confidence && (
                          <p className="mt-1 text-yellow-400/70">Confidence: {v.confidence}</p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              ) : !xssData?.note && (
                <div className="flex items-center gap-2 text-emerald-400 text-sm font-mono">
                  <ShieldCheck className="w-4 h-4" /> No obvious reflective points.
                </div>
              )}
            </div>
          )}
        </motion.div>

      </div>
    </div>
  );
};

export default ResultCards;
