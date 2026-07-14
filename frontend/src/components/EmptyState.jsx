import { Search, Zap } from 'lucide-react';

export default function EmptyState({ icon: Icon = Search, title, description, action, onAction }) {
  return (
    <div style={{
      display: 'flex',
      flexDirection: 'column',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '60px 20px',
      textAlign: 'center',
    }}>
      <div style={{
        width: 64,
        height: 64,
        borderRadius: '50%',
        background: 'var(--bg-elevated)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        marginBottom: 20,
      }}>
        <Icon size={28} style={{ color: 'var(--text-muted)' }} />
      </div>
      <h3 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: 8, color: 'var(--text-primary)' }}>
        {title}
      </h3>
      <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', maxWidth: 400, marginBottom: action ? 20 : 0 }}>
        {description}
      </p>
      {action && (
        <button className="btn btn-primary" onClick={onAction}>
          <Zap size={16} /> {action}
        </button>
      )}
    </div>
  );
}
