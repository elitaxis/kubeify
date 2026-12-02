// Contour linework: closed, slightly irregular rings around a summit, drawn as exact geometry.
// Deterministic so server and client render the same paths.

interface RingOptions {
  cx: number
  cy: number
  radius: number
  wobble: number
  phase: number
}

export function ring({ cx, cy, radius, wobble, phase }: RingOptions): string {
  const steps = 72
  let d = ""
  for (let i = 0; i <= steps; i++) {
    const t = (i / steps) * Math.PI * 2
    const r =
      radius *
      (1 + wobble * Math.sin(2 * t + phase) + wobble * 0.6 * Math.sin(3 * t + phase * 1.7) + wobble * 0.3 * Math.cos(5 * t))
    const x = cx + r * Math.cos(t)
    const y = cy + r * 0.82 * Math.sin(t)
    d += `${i === 0 ? "M" : "L"}${x.toFixed(2)} ${y.toFixed(2)}`
  }
  return `${d}Z`
}

export function contourRings(count: number, size: number, seed = 1): string[] {
  const rings: string[] = []
  const peakX = size * 0.58
  const peakY = size * 0.44
  for (let i = 0; i < count; i++) {
    const k = (i + 1) / count
    rings.push(
      ring({
        cx: peakX - k * size * 0.08,
        cy: peakY + k * size * 0.06,
        radius: size * 0.06 + k * size * 0.4,
        wobble: 0.05 + k * 0.07,
        phase: seed + i * 0.35,
      }),
    )
  }
  return rings
}

export function ContourField({ size = 200, rings = 7, seed = 1, className }: { size?: number; rings?: number; seed?: number; className?: string }) {
  const paths = contourRings(rings, size, seed)
  return (
    <svg viewBox={`0 0 ${size} ${size}`} aria-hidden="true" focusable="false" className={className}>
      {paths.map((d, index) => (
        <path
          key={d}
          d={d}
          fill="none"
          stroke="var(--color-contour)"
          strokeWidth={index % 4 === 3 ? 1.6 : 0.9}
          vectorEffect="non-scaling-stroke"
        />
      ))}
      <path d={`M${size * 0.58} ${size * 0.44 - 6}l4.5 7.5h-9Z`} fill="var(--color-text-muted)" />
    </svg>
  )
}
