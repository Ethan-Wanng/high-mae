import { useEffect, useRef, useState, type ReactNode } from 'react'

/**
 * Micro-Interaction #7: Aurora Mesh + Film Noise
 * Slow-drifting low-saturation radial orbs driven by the active Wing network mode.
 * Also supplies real colour gradients behind WebGL2 Liquid Glass clear controls.
 */
export function AuroraBackdrop() {
  return (
    <>
      <div aria-hidden="true" className="wing-aurora-stage">
        <div className="wing-aurora-orb wing-aurora-orb-1" />
        <div className="wing-aurora-orb wing-aurora-orb-2" />
        <div className="wing-aurora-orb wing-aurora-orb-3" />
      </div>
      <div aria-hidden="true" className="wing-film-noise" />
    </>
  )
}

/**
 * Micro-Interaction #1: Mouse Spotlight Border Glow
 * Updates --mouse-x / --mouse-y via requestAnimationFrame on fine pointers only.
 */
export function SpotlightGroup({
  className = '',
  children,
}: {
  className?: string
  children: ReactNode
}) {
  const ref = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number>(0)

  const handleMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'mouse') return
    const clientX = e.clientX
    const clientY = e.clientY
    if (rafRef.current) cancelAnimationFrame(rafRef.current)
    rafRef.current = requestAnimationFrame(() => {
      const container = ref.current
      if (!container) return
      const cards = container.querySelectorAll<HTMLElement>('.wing-spotlight-card')
      for (let i = 0; i < cards.length; i++) {
        const card = cards[i]
        const rect = card.getBoundingClientRect()
        card.style.setProperty('--mouse-x', `${clientX - rect.left}px`)
        card.style.setProperty('--mouse-y', `${clientY - rect.top}px`)
      }
    })
  }

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current)
    }
  }, [])

  return (
    <div ref={ref} onPointerMove={handleMove} className={`wing-spotlight-group ${className}`}>
      {children}
    </div>
  )
}

/**
 * Micro-Interaction #14: Mechanical Number Ticker / Odometer
 * Smooth easeOutExpo interpolation with tabular-nums to prevent horizontal jitter.
 */
export function NumberTicker({
  value,
  format,
  className = '',
  duration = 280,
}: {
  value: number
  format: (n: number) => string
  className?: string
  duration?: number
}) {
  const [display, setDisplay] = useState(value)
  const prevRef = useRef(value)

  useEffect(() => {
    const startVal = prevRef.current
    const endVal = value
    if (startVal === endVal) return

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduced || duration <= 0) {
      prevRef.current = endVal
      setDisplay(endVal)
      return
    }

    let rafId = 0
    const start = performance.now()
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / duration)
      const eased = t === 1 ? 1 : 1 - Math.pow(2, -10 * t)
      const current = startVal + (endVal - startVal) * eased
      setDisplay(current)
      if (t < 1) {
        rafId = requestAnimationFrame(step)
      } else {
        prevRef.current = endVal
      }
    }
    rafId = requestAnimationFrame(step)
    return () => cancelAnimationFrame(rafId)
  }, [value, duration])

  return <span className={`wing-tabular ${className}`}>{format(display)}</span>
}
