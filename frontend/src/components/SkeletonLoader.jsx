export function SkeletonText({ lines = 3, className = '' }) {
  return (
    <div className={className}>
      {Array.from({ length: lines }).map((_, i) => (
        <div
          key={i}
          className="skeleton skeleton-text"
          style={{ width: i === lines - 1 ? '60%' : '100%' }}
        />
      ))}
    </div>
  );
}

export function SkeletonCard({ height = 120, className = '' }) {
  return <div className={`skeleton ${className}`} style={{ height }} />;
}

export function SkeletonTable({ rows = 5 }) {
  return (
    <div className="table-container">
      <div className="skeleton" style={{ height: 44 }} />
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton" style={{ height: 48, marginTop: 1 }} />
      ))}
    </div>
  );
}

export default SkeletonCard;
