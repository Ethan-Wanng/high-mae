import QRCode from 'qrcode'
import { useEffect, useState } from 'react'

export function QrCodeSvg({ text, size = 188 }: { text: string; size?: number }) {
  const [dataUrl, setDataUrl] = useState<string>('')

  useEffect(() => {
    let active = true
    if (!text.trim()) {
      setDataUrl('')
      return
    }
    QRCode.toDataURL(text, {
      width: size,
      margin: 2,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (active) setDataUrl(url)
      })
      .catch(() => {
        if (active) setDataUrl('')
      })
    return () => {
      active = false
    }
  }, [text, size])

  if (!dataUrl) {
    return (
      <div
        className="grid place-items-center rounded-2xl bg-white/90 text-xs text-slate-500"
        style={{ width: size, height: size }}
      >
        —
      </div>
    )
  }

  return (
    <img
      src={dataUrl}
      alt="QR"
      width={size}
      height={size}
      className="rounded-2xl bg-white p-1.5 shadow-sm"
    />
  )
}
