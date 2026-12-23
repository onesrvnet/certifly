import { describe, expect, it } from 'vitest'
import { castReader, castSize, clockLabel } from '../../app/utils/asciicast'

describe('asciicast', () => {
  const text = '{"version":2,"width":100,"height":30,"command":"top"}\n[0.5,"o","a\\u001b[1m"]\n[1,"r","120x40"]\nbroken\n[2,"o","b"]\n'

  it('reads a recording that arrives cut anywhere', () => {
    for (let size = 1; size < text.length; size += 5) {
      const reader = castReader()
      const events = []
      for (let i = 0; i < text.length; i += size) events.push(...reader.read(text.slice(i, i + size)))
      expect(reader.header).toMatchObject({ width: 100, height: 30, command: 'top' })
      expect(events).toEqual([[0.5, 'o', 'a\u001b[1m'], [1, 'r', '120x40'], [2, 'o', 'b']])
    }
  })

  it('reads sizes and shows times', () => {
    expect(castSize('120x40')).toEqual({ cols: 120, rows: 40 })
    expect(castSize('0x40')).toBeNull()
    expect(castSize('99999x1')).toBeNull()
    expect(clockLabel(187.9)).toBe('3:07')
    expect(clockLabel(3727)).toBe('1:02:07')
  })
})
