const PATHS = {
  overview: 'M3.5 3.5h7v6h-7z M13.5 3.5h7v9h-7z M3.5 12.5h7v8h-7z M13.5 15.5h7v5h-7z',
  assets: 'M12 3.5 21 8 12 12.5 3 8z M3 12l9 4.5 9-4.5 M3 16l9 4.5 9-4.5',
  findings: 'M5 21V4m0 1c5-4 9 4 14 0v10c-5 4-9-4-14 0',
  vulns: 'M12 3.5c2.5 2 5 2.7 8 3v5.3c0 4.4-3.5 7.4-8 9.2-4.5-1.8-8-4.8-8-9.2V6.5c3-.3 5.5-1 8-3z M12 8.5v4.5m0 3v.1',
  scans: 'M20.5 12a8.5 8.5 0 1 1-5.2-7.8 M16.6 13.7a5 5 0 1 1-6.3-6.4 M12 12l7.5-7.5',
  alerts: 'M3 12h4l2.5-7 4.5 14 2.5-7H21',
  reports: 'M6 3.5h8l4 4v13H6z M14 3.5V8h4 M9 12h6m-6 4h6',
}

export function HeaderIcon({ name }: { name: keyof typeof PATHS }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      <path d={PATHS[name]} />
    </svg>
  )
}
