<script setup lang="ts">
import '@xterm/xterm/css/xterm.css'

import { PauseIcon, PlayIcon, RadioIcon } from '@lucide/vue'
import type { Terminal } from '@xterm/xterm'

import type { SshRecording } from '~/types/api'

/**
 * Plays a recording in a terminal. One that still grows is followed: it opens at its end and
 * shows what happens as it arrives. File transfers and forwarded ports are lists, not something
 * to watch, so those open at the end too.
 */
const props = defineProps<{ recording: SshRecording; live?: boolean }>()
const { t } = useI18n()
const rpc = useRpc()
const errorMessage = useErrorMessage()

/** What a browser tab keeps of one recording. */
const MAX_TEXT = 64 * 1024 * 1024
const LIVE_POLL_MS = 2000
const SPEEDS = [1, 2, 4, 8]
const FONT_SIZE = 13
/** Width of a character of a monospace font, relative to its size. */
const FONT_RATIO = 0.602

const frame = useTemplateRef<HTMLDivElement>('frame')
const screen = useTemplateRef<HTMLDivElement>('screen')
const loading = ref(true)
const failed = ref('')
const cut = ref(false)
const complete = ref(false)
const command = ref('')
const duration = ref(0)
const position = ref(0)
const playing = ref(false)
const following = ref(false)
const speed = ref(1)

// Not reactive: a recording can have a hundred thousand events.
const events: CastEvent[] = []
const reader = castReader()
let applied = 0
let term: Terminal | null = null
let gone = false
let tick = 0
let previous = 0
let began = 0

function fit() {
  if (!term || !frame.value) return
  // As large as fits the width, but never too small to read; then it scrolls sideways.
  term.options.fontSize = Math.max(7, Math.min(FONT_SIZE, Math.floor(((frame.value.clientWidth - 24) / term.cols / FONT_RATIO) * 2) / 2))
}

function resize(cols: number, rows: number) {
  if (!term || (term.cols === cols && term.rows === rows)) return
  term.resize(cols, rows)
  fit()
}

function restart() {
  term?.reset()
  resize(reader.header?.width || 80, reader.header?.height || 24)
  applied = 0
}

/** Show the terminal as it was at a moment. */
function show(at: number) {
  if (applied > 0 && events[applied - 1]![0] > at) restart()
  let output = ''
  while (applied < events.length && events[applied]![0] <= at) {
    const [, kind, data] = events[applied++]!
    if (kind === 'o') output += data
    else if (kind === 'r') {
      const size = castSize(data)
      if (!size) continue
      if (output) term?.write(output)
      output = ''
      // In the order of the recording: writes wait in a queue, so the new size waits there too.
      term?.write('', () => resize(size.cols, size.rows))
    }
  }
  if (output) term?.write(output)
  position.value = at
}

function step(now: number) {
  if (!playing.value) return
  const next = position.value + ((now - previous) / 1000) * speed.value
  previous = now
  if (next >= duration.value) {
    show(duration.value)
    playing.value = false
    following.value = !complete.value
    return
  }
  show(next)
  tick = requestAnimationFrame(step)
}

function toggle() {
  if (playing.value) {
    playing.value = false
    return
  }
  if (position.value >= duration.value) show(0)
  following.value = false
  playing.value = true
  previous = performance.now()
  tick = requestAnimationFrame(step)
}

function seek(event: Event) {
  playing.value = false
  following.value = false
  show(Number((event.target as HTMLInputElement).value))
}

function follow() {
  playing.value = false
  following.value = true
  show(duration.value)
}

function faster() {
  speed.value = SPEEDS[(SPEEDS.indexOf(speed.value) + 1) % SPEEDS.length]!
}

async function load() {
  let next: { index?: number; offset?: number } = {}
  let size = 0
  while (!gone) {
    const { data } = await rpc('ssh_recordings.get', { id: props.recording.id, ...next })
    if (gone) return
    next = data.next
    size += data.text.length
    for (const event of reader.read(data.text)) events.push(event)
    if (reader.header && !began) {
      began = 1
      if (props.recording.kind === 'command') command.value = reader.header.command ?? ''
      restart()
    }
    if (events.length) duration.value = events.at(-1)![0]
    if (following.value) show(duration.value)
    complete.value = data.complete
    if (data.complete) {
      following.value = false
      break
    }
    if (size > MAX_TEXT) {
      cut.value = true
      break
    }
    if (!data.text) {
      loading.value = false
      await new Promise((resolve) => setTimeout(resolve, LIVE_POLL_MS))
    }
  }
  loading.value = false
}

const observer = import.meta.client ? new ResizeObserver(fit) : null

onMounted(async () => {
  try {
    const { Terminal } = await import('@xterm/xterm')
    if (gone || !screen.value) return
    const style = getComputedStyle(screen.value)
    term = new Terminal({
      disableStdin: true,
      cursorInactiveStyle: 'outline',
      fontFamily: style.fontFamily,
      fontSize: FONT_SIZE,
      scrollback: 5000,
      theme: { background: style.getPropertyValue('--terminal').trim(), foreground: style.getPropertyValue('--terminal-foreground').trim() },
      // What a server printed must not open anything here.
      linkHandler: { activate: () => {} },
    })
    term.open(screen.value)
    observer!.observe(frame.value!)
    following.value = !!props.live || props.recording.kind === 'sftp' || props.recording.kind === 'port_forwarding'
    await load()
  } catch (error) {
    failed.value = errorMessage(error)
    loading.value = false
  }
})
onBeforeUnmount(() => {
  gone = true
  playing.value = false
  cancelAnimationFrame(tick)
  observer?.disconnect()
  term?.dispose()
})
</script>

<template>
  <div class="flex min-w-0 flex-col overflow-hidden rounded-lg border">
    <div v-if="command" class="truncate border-b px-3 py-2 font-mono text-xs text-muted-foreground" :title="command">{{ command }}</div>
    <p v-if="failed" class="px-4 py-10 text-center text-sm text-destructive" role="alert">{{ failed }}</p>
    <div v-show="!failed" ref="frame" class="min-h-40 overflow-x-auto bg-terminal p-3">
      <div ref="screen" class="w-max font-mono" />
    </div>
    <div v-if="!failed" class="flex items-center gap-3 border-t px-3 py-2">
      <Button variant="ghost" size="icon-sm" :disabled="!duration" :aria-label="playing ? t('sshReplay.pause') : t('sshReplay.play')" :title="playing ? t('sshReplay.pause') : t('sshReplay.play')" @click="toggle">
        <PauseIcon v-if="playing" /><PlayIcon v-else />
      </Button>
      <input type="range" class="h-1 min-w-0 flex-1 cursor-pointer accent-primary" min="0" :max="duration || 1" step="any" :value="position" :disabled="!duration" :aria-label="t('sshReplay.position')" :aria-valuetext="clockLabel(position)" @input="seek">
      <span class="shrink-0 text-xs text-muted-foreground tabular-nums">{{ clockLabel(position) }} / {{ clockLabel(duration) }}</span>
      <Button v-if="live && !complete && !cut" :variant="following ? 'secondary' : 'ghost'" size="sm" :aria-pressed="following" @click="follow"><RadioIcon :class="following && 'text-danger'" />{{ t('sshReplay.live') }}</Button>
      <Button variant="ghost" size="sm" class="tabular-nums" :aria-label="t('sshReplay.speed', { speed })" :title="t('sshReplay.speed', { speed })" @click="faster">{{ speed }}x</Button>
    </div>
    <p v-if="cut" class="border-t px-3 py-2 text-xs text-warning">{{ t('sshReplay.cut') }}</p>
    <p v-else-if="loading" class="sr-only" role="status">{{ t('sshReplay.loading') }}</p>
  </div>
</template>
