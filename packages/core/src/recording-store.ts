import { mkdir, open, rm } from 'node:fs/promises'
import { join } from 'node:path'

/** Where the encrypted chunks of session recordings lie. */
export interface RecordingStore {
  /** Write at an offset and make sure it is on the disk before returning. */
  write(id: string, offset: number, data: Uint8Array): Promise<void>
  /** Exactly `length` bytes, or an error. */
  read(id: string, offset: number, length: number): Promise<Uint8Array>
  /** Deleting one that does not exist is fine. */
  delete(id: string): Promise<void>
}

/** Recordings as files, spread over 256 directories so none gets too large. */
export class FileRecordingStore implements RecordingStore {
  constructor(private readonly root: string) {}

  #path(id: string) {
    // Ids are uuids made by the database; anything else must not become part of a path.
    if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) throw new Error('Not a recording id')
    return { dir: join(this.root, id.slice(0, 2)), file: join(this.root, id.slice(0, 2), `${id}.rec`) }
  }

  async write(id: string, offset: number, data: Uint8Array) {
    const { dir, file } = this.#path(id)
    if (offset === 0) await mkdir(dir, { recursive: true, mode: 0o700 })
    const handle = await open(file, offset === 0 ? 'w' : 'r+', 0o600)
    try {
      for (let done = 0; done < data.byteLength; ) done += (await handle.write(data, done, data.byteLength - done, offset + done)).bytesWritten
      await handle.datasync()
    } finally {
      await handle.close()
    }
  }

  async read(id: string, offset: number, length: number) {
    const handle = await open(this.#path(id).file, 'r')
    try {
      const out = new Uint8Array(length)
      for (let done = 0; done < length; ) {
        const { bytesRead } = await handle.read(out, done, length - done, offset + done)
        if (!bytesRead) throw new Error(`Recording ${id} is shorter than it should be`)
        done += bytesRead
      }
      return out
    } finally {
      await handle.close()
    }
  }

  async delete(id: string) {
    await rm(this.#path(id).file, { force: true })
  }
}
