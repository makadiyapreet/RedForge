import { AlertTriangle, AlertCircle, AlertOctagon, Info, ShieldCheck } from 'lucide-react';

const config = {
  critical: { icon: AlertOctagon, className: 'badge-critical', label: 'Critical' },
  high:     { icon: AlertTriangle, className: 'badge-high', label: 'High' },
  medium:   { icon: AlertCircle, className: 'badge-medium', label: 'Medium' },
  low:      { icon: Info, className: 'badge-low', label: 'Low' },
  info:     { icon: ShieldCheck, className: 'badge-info', label: 'Info' },
};

export default function SeverityBadge({ severity, showIcon = true, size = 'default' }) {
  const sev = (severity || 'info').toLowerCase();
  const cfg = config[sev] || config.info;
  const Icon = cfg.icon;
  const iconSize = size === 'sm' ? 12 : 14;

  return (
    <span className={`badge ${cfg.className}`}>
      {showIcon && <Icon size={iconSize} />}
      {cfg.label}
    </span>
  );
}
