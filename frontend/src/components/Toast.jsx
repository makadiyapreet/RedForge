import { useState, useEffect, createContext, useContext, useCallback } from 'react';
import { X, AlertTriangle, CheckCircle, Info } from 'lucide-react';

const ToastContext = createContext();

export function useToast() {
  return useContext(ToastContext);
}

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);

  const addToast = useCallback((message, type = 'info', duration = 5000) => {
    const id = Date.now() + Math.random();
    setToasts(prev => [...prev, { id, message, type }]);
    if (duration > 0) {
      setTimeout(() => {
        setToasts(prev => prev.filter(t => t.id !== id));
      }, duration);
    }
  }, []);

  const removeToast = useCallback((id) => {
    setToasts(prev => prev.filter(t => t.id !== id));
  }, []);

  return (
    <ToastContext.Provider value={{ addToast, removeToast }}>
      {children}
      <div className="toast-container">
        {toasts.map(toast => (
          <Toast key={toast.id} toast={toast} onClose={() => removeToast(toast.id)} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

function Toast({ toast, onClose }) {
  const icons = {
    critical: <AlertTriangle size={18} style={{ color: 'var(--critical)' }} />,
    success: <CheckCircle size={18} style={{ color: 'var(--success)' }} />,
    info: <Info size={18} style={{ color: 'var(--cyan)' }} />,
  };

  return (
    <div className={`toast toast-${toast.type}`}>
      {icons[toast.type] || icons.info}
      <span style={{ flex: 1, fontSize: '0.875rem' }}>{toast.message}</span>
      <button className="btn-ghost" onClick={onClose} style={{ padding: 4, cursor: 'pointer', background: 'none', border: 'none', color: 'var(--text-secondary)' }}>
        <X size={16} />
      </button>
    </div>
  );
}
