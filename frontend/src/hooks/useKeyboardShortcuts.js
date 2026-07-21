import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';

/**
 * Global keyboard shortcuts for RedForge.
 * 
 * Shortcuts:
 *   g + d  → Dashboard
 *   g + n  → New Scan
 *   g + f  → Findings
 *   g + r  → Reports
 *   g + e  → Recon Explorer
 *   g + m  → Attack Surface Map
 *   g + s  → Settings
 *   ?      → Show shortcuts help
 */
export function useKeyboardShortcuts({ onShowHelp } = {}) {
  const navigate = useNavigate();

  useEffect(() => {
    let waitingForG = false;
    let gTimeout = null;

    const handleKeyDown = (e) => {
      // Don't trigger in input fields
      const target = e.target;
      if (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable) {
        return;
      }

      // ? key — show shortcuts help
      if (e.key === '?' && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        onShowHelp?.();
        return;
      }

      // "g" prefix navigation (vim-style)
      if (e.key === 'g' && !e.metaKey && !e.ctrlKey && !waitingForG) {
        waitingForG = true;
        gTimeout = setTimeout(() => { waitingForG = false; }, 500);
        return;
      }

      if (waitingForG) {
        waitingForG = false;
        clearTimeout(gTimeout);

        const routes = {
          'd': '/',
          'n': '/scan/new',
          'f': '/findings',
          'r': '/reports',
          'e': '/recon',
          'm': '/attack-map',
          's': '/settings',
          't': '/trends',
        };

        const route = routes[e.key];
        if (route) {
          e.preventDefault();
          navigate(route);
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      clearTimeout(gTimeout);
    };
  }, [navigate, onShowHelp]);
}

/**
 * Keyboard shortcuts help data for display.
 */
export const SHORTCUTS = [
  { keys: ['⌘', 'K'], description: 'Command Palette' },
  { keys: ['g', 'd'], description: 'Go to Dashboard' },
  { keys: ['g', 'n'], description: 'New Scan' },
  { keys: ['g', 'f'], description: 'Findings' },
  { keys: ['g', 'r'], description: 'Reports' },
  { keys: ['g', 'e'], description: 'Recon Explorer' },
  { keys: ['g', 'm'], description: 'Attack Surface Map' },
  { keys: ['g', 's'], description: 'Settings' },
  { keys: ['g', 't'], description: 'Trends' },
  { keys: ['?'], description: 'Show Shortcuts' },
];
