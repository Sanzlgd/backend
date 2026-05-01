import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Terminal, Shield, Scan, Search, Download } from 'lucide-react';
import ResultCards from './components/ResultCards';

function App() {
  const [url, setUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0);
  const [results, setResults] = useState(null);
  const [sessionId, setSessionId] = useState(null);
  const [error, setError] = useState(null);

  const steps = [
    "Initializing bypass protocol...",
    "Injecting scanning agents...",
    "Analyzing security headers...",
    "Probing open ports...",
    "Testing for XSS vulnerabilities...",
    "Compiling threat report..."
  ];

  const handleScan = async (e) => {
    e.preventDefault();
    if (!url) return;

    setIsScanning(true);
    setResults(null);
    setError(null);
    setScanStep(0);

    // Simulate terminal typing
    const interval = setInterval(() => {
      setScanStep(prev => {
        if (prev < steps.length - 1) return prev + 1;
        clearInterval(interval);
        return prev;
      });
    }, 800);

    try {
      const response = await fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });

      const data = await response.json();
      
      clearInterval(interval);
      if (response.ok) {
        setResults(data.results);
        setSessionId(data.session_id);
      } else {
        setError(data.detail || "Scan failed.");
      }
    } catch (err) {
      clearInterval(interval);
      setError("Failed to connect to scanner backend.");
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div className="min-h-screen p-6 flex flex-col items-center justify-center font-sans">
      
      {/* Header */}
      <header className="absolute top-6 left-6 flex items-center gap-2 font-mono text-xl font-bold tracking-tighter">
        <Shield className="text-accent" />
        <span>VULN<span className="text-accent">SCAN</span>.io</span>
      </header>

      {/* Main Hero */}
      <motion.div 
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        className="w-full max-w-3xl text-center z-10 mt-20 md:mt-0"
      >
        <h1 className="text-5xl md:text-7xl font-bold tracking-tighter mb-6">
          Expose Your <span className="text-transparent bg-clip-text bg-gradient-to-r from-accent to-primary">Vulnerabilities.</span>
        </h1>
        <p className="text-xl text-muted font-mono mb-12">
          Lightning-fast security assessment. No installation required.
        </p>

        {/* Search Bar */}
        <form onSubmit={handleScan} className="relative max-w-2xl mx-auto flex flex-col md:flex-row gap-4">
          <div className="relative flex-grow">
            <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 text-muted" />
            <input 
              type="text" 
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={isScanning}
              className="w-full bg-surface border-2 border-border focus:border-accent text-white py-4 pl-12 pr-4 text-lg font-mono placeholder-white/20 outline-none transition-colors"
              style={{ boxShadow: '4px 4px 0px 0px rgba(38,38,38,1)' }}
            />
          </div>
          <button 
            type="submit"
            disabled={isScanning || !url}
            className="bg-accent hover:bg-emerald-400 text-black font-bold py-4 px-8 text-lg flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
            style={{ boxShadow: '4px 4px 0px 0px rgba(255,255,255,1)' }}
          >
            {isScanning ? <Terminal className="animate-pulse" /> : <Scan />}
            {isScanning ? 'SCANNING...' : 'SCAN NOW'}
          </button>
        </form>

        {error && (
          <p className="text-red-400 mt-6 font-mono bg-red-900/20 py-2 border border-red-500/30 inline-block px-4">
            ERROR: {error}
          </p>
        )}
      </motion.div>

      {/* Terminal Loader */}
      <AnimatePresence>
        {isScanning && (
          <motion.div 
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            className="mt-12 w-full max-w-2xl bg-black border border-white/10 p-6 font-mono text-sm text-green-400 shadow-brutal text-left overflow-hidden"
          >
            <div className="flex items-center gap-2 mb-4 border-b border-white/10 pb-2">
              <div className="w-3 h-3 rounded-full bg-red-500"></div>
              <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
              <div className="w-3 h-3 rounded-full bg-green-500"></div>
              <span className="ml-2 text-white/50 text-xs">scanner.exe</span>
            </div>
            {steps.slice(0, scanStep + 1).map((step, idx) => (
              <motion.div 
                key={idx}
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                className="mb-2 flex items-center"
              >
                <span className="text-muted mr-2">&gt;</span>
                {step}
                {idx === scanStep && <span className="animate-pulse ml-1 inline-block w-2 h-4 bg-green-400"></span>}
              </motion.div>
            ))}
          </motion.div>
        )}
      </AnimatePresence>

      {/* Results */}
      {!isScanning && results && (
        <div className="w-full flex flex-col items-center pb-20">
          <ResultCards results={results} />

          {/* Free PDF Download */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.5 }}
            className="mt-8"
          >
            <a
              href={`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/download-report/${sessionId}`}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-3 bg-surface border-2 border-accent text-accent hover:bg-accent hover:text-black font-bold py-3 px-8 text-lg transition-colors font-mono"
              style={{ boxShadow: '4px 4px 0px 0px rgba(16,185,129,1)' }}
            >
              <Download className="w-5 h-5" />
              DOWNLOAD PDF REPORT
            </a>
          </motion.div>
        </div>
      )}

    </div>
  );
}

export default App;
