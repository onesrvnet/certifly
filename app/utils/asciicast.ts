/** The first line of an asciicast v2 recording. */
export interface CastHeader {
  width: number
  height: number
  /** Unix time of the start. */
  timestamp?: number
  command?: string
}
/** Seconds from the start, `o` for output or `r` for a new size, and the output or the size. */
export type CastEvent = [number, string, string]

/** Reads an asciicast that arrives in parts, which can end in the middle of a line. */
export function castReader() {
  let rest = ''
  let header: CastHeader | null = null
  return {
    get header() {
      return header
    },
    /** The events that the next part completes. Lines that cannot be read are left out. */
    read(text: string): CastEvent[] {
      const lines = (rest + text).split('\n')
      rest = lines.pop()!
      const events: CastEvent[] = []
      for (const line of lines) {
        let value: unknown
        try {
          value = JSON.parse(line)
        } catch {
          continue
        }
        if (Array.isArray(value)) {
          if (typeof value[0] === 'number' && typeof value[1] === 'string' && typeof value[2] === 'string') events.push(value as CastEvent)
        } else if (!header && value && typeof value === 'object') {
          header = value as CastHeader
        }
      }
      return events
    },
  }
}

/** The size in an `r` event, such as `120x40`. */
export function castSize(value: string): { cols: number; rows: number } | null {
  const match = /^(\d{1,4})x(\d{1,4})$/.exec(value)
  if (!match) return null
  const [cols, rows] = [Number(match[1]), Number(match[2])]
  return cols && rows ? { cols, rows } : null
}

/** "3:07" or "1:02:07". */
export function clockLabel(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds))
  const [h, m, s] = [Math.floor(total / 3600), Math.floor((total % 3600) / 60), total % 60]
  const two = (n: number) => String(n).padStart(2, '0')
  return h ? `${h}:${two(m)}:${two(s)}` : `${m}:${two(s)}`
}
