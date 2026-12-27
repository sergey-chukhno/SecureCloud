export interface ScanlineOverlayProps {
  enabled?: boolean;
}

export function ScanlineOverlay({ enabled = true }: ScanlineOverlayProps) {
  if (!enabled) {
    return null;
  }
  return <div aria-hidden="true" className="hud-scanlines pointer-events-none fixed inset-0 z-50" />;
}
