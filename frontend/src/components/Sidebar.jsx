import { NavLink } from 'react-router-dom';
import { useState } from 'react';
import {
  LayoutDashboard, Scan, Search, Target, FileText, Globe,
  Settings, ChevronLeft, ChevronRight, Map, TrendingUp,
  Shield, Zap, Command
} from 'lucide-react';

const navItems = [
  { path: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { path: '/scan/new', icon: Zap, label: 'New Scan' },
  { path: '/findings', icon: Target, label: 'Findings' },
  { path: '/reports', icon: FileText, label: 'Reports' },
  { path: '/recon', icon: Globe, label: 'Recon Explorer' },
  { path: '/attack-map', icon: Map, label: 'Attack Surface' },
  { path: '/trends', icon: TrendingUp, label: 'Trend View' },
  { divider: true },
  { path: '/settings', icon: Settings, label: 'Settings' },
];

export default function Sidebar({ collapsed, onToggle, onCommandPalette }) {
  return (
    <aside style={{
      position: 'fixed',
      top: 0,
      left: 0,
      width: collapsed ? 'var(--sidebar-collapsed)' : 'var(--sidebar-width)',
      height: '100vh',
      background: 'var(--bg-secondary)',
      borderRight: '1px solid var(--border-default)',
      display: 'flex',
      flexDirection: 'column',
      transition: 'width var(--transition-slow)',
      zIndex: 100,
      overflow: 'hidden',
    }}>
      {/* Logo */}
      <div style={{
        padding: collapsed ? '20px 12px' : '20px 20px',
        borderBottom: '1px solid var(--border-default)',
        display: 'flex',
        alignItems: 'center',
        gap: 12,
        minHeight: 'var(--header-height)',
      }}>
        <div style={{
          width: 36,
          height: 36,
          borderRadius: 'var(--radius-md)',
          background: 'linear-gradient(135deg, var(--accent), #FF6B35)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          flexShrink: 0,
          boxShadow: 'var(--glow-red)',
        }}>
          <Shield size={20} color="white" />
        </div>
        {!collapsed && (
          <div>
            <div style={{ fontWeight: 800, fontSize: '1.1rem', letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>
              RedForge
            </div>
            <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
              Exploit Framework
            </div>
          </div>
        )}
      </div>

      {/* Command Palette Trigger */}
      {!collapsed && (
        <button
          onClick={onCommandPalette}
          style={{
            margin: '12px 12px 4px',
            padding: '8px 12px',
            background: 'var(--bg-input)',
            border: '1px solid var(--border-default)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--text-muted)',
            fontSize: '0.8rem',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            cursor: 'pointer',
            transition: 'all var(--transition-fast)',
          }}
          onMouseEnter={e => { e.target.style.borderColor = 'var(--border-active)'; }}
          onMouseLeave={e => { e.target.style.borderColor = 'var(--border-default)'; }}
        >
          <Command size={14} />
          <span>Search...</span>
          <kbd style={{
            marginLeft: 'auto',
            padding: '2px 6px',
            borderRadius: 4,
            background: 'var(--bg-elevated)',
            fontSize: '0.65rem',
            border: '1px solid var(--border-default)',
          }}>⌘K</kbd>
        </button>
      )}

      {/* Navigation */}
      <nav style={{ flex: 1, padding: '8px', overflowY: 'auto' }}>
        {navItems.map((item, i) => {
          if (item.divider) {
            return <div key={i} style={{ height: 1, background: 'var(--border-default)', margin: '8px 0' }} />;
          }
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              style={({ isActive }) => ({
                display: 'flex',
                alignItems: 'center',
                gap: 12,
                padding: collapsed ? '10px 14px' : '10px 12px',
                margin: '2px 0',
                borderRadius: 'var(--radius-md)',
                color: isActive ? 'var(--text-primary)' : 'var(--text-secondary)',
                background: isActive ? 'var(--bg-elevated)' : 'transparent',
                textDecoration: 'none',
                fontSize: '0.875rem',
                fontWeight: isActive ? 600 : 400,
                transition: 'all var(--transition-fast)',
                justifyContent: collapsed ? 'center' : 'flex-start',
                position: 'relative',
              })}
            >
              {({ isActive }) => (
                <>
                  {isActive && (
                    <div style={{
                      position: 'absolute',
                      left: 0,
                      top: '50%',
                      transform: 'translateY(-50%)',
                      width: 3,
                      height: 20,
                      borderRadius: 2,
                      background: 'var(--accent)',
                    }} />
                  )}
                  <Icon size={18} style={{ flexShrink: 0, color: isActive ? 'var(--accent)' : undefined }} />
                  {!collapsed && <span>{item.label}</span>}
                </>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Collapse Toggle */}
      <button
        onClick={onToggle}
        style={{
          padding: '12px',
          borderTop: '1px solid var(--border-default)',
          background: 'none',
          border: 'none',
          borderTop: '1px solid var(--border-default)',
          color: 'var(--text-secondary)',
          cursor: 'pointer',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          transition: 'color var(--transition-fast)',
        }}
        onMouseEnter={e => e.target.style.color = 'var(--text-primary)'}
        onMouseLeave={e => e.target.style.color = 'var(--text-secondary)'}
      >
        {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
      </button>
    </aside>
  );
}
