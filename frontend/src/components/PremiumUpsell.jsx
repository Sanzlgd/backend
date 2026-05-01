import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Download, Lock, Loader2 } from 'lucide-react';

const PremiumUpsell = ({ sessionId }) => {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleCheckout = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/create-checkout-session`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ session_id: sessionId })
      });
      
      const data = await response.json();
      
      if (data.url) {
        window.location.href = data.url;
      } else {
        setError("Failed to initialize checkout.");
      }
    } catch (err) {
      setError("Network error. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <motion.div 
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ delay: 0.5 }}
      className="mt-12 w-full max-w-2xl mx-auto glass-panel p-8 text-center brutal-border relative overflow-hidden group"
    >
      <div className="absolute top-0 right-0 p-4 opacity-10 group-hover:opacity-20 transition-opacity">
        <Lock w={120} h={120} />
      </div>
      
      <h2 className="text-2xl font-bold font-mono mb-4">Unlock Detailed Report</h2>
      <p className="text-muted mb-6 max-w-lg mx-auto">
        Get a comprehensive, multi-page PDF export of your scan results, including remediation steps and full endpoint analysis.
      </p>
      
      <button 
        onClick={handleCheckout}
        disabled={loading}
        className="bg-accent hover:bg-emerald-400 text-black font-bold py-3 px-8 text-lg flex items-center justify-center gap-2 mx-auto transition-colors disabled:opacity-50"
        style={{ boxShadow: '4px 4px 0px 0px rgba(255,255,255,1)' }}
      >
        {loading ? <Loader2 className="animate-spin" /> : <Download />}
        {loading ? "Redirecting..." : "Download Full PDF - $9.99"}
      </button>
      
      {error && <p className="text-red-400 mt-4 text-sm font-mono">{error}</p>}
      
    </motion.div>
  );
};

export default PremiumUpsell;
